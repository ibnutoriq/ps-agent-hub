# Design Document: PS5 Remote Control Hub untuk Claude Code, Codex CLI, Gemini CLI & Antigravity

**Tanggal:** 2026-12-23  
**Status:** Siap Review & Persetujuan Pengguna *(telah melewati Builder Check)*  
**Target Lokasi Proyek (setelah disetujui):** `/Users/ibnutoriq/.gemini/antigravity/scratch/ps5-agent-hub`

---

## 1. Intent & The Why

Ketika menjalankan satu atau beberapa AI coding agents sekaligus (**Claude Code**, **OpenAI Codex CLI**, **Gemini CLI**, dan **Google Antigravity**) di **Mac Studio M5 Max**, sering muncul jeda tunggu saat agent mengerjakan tugas panjang (riset, edit multi-file, build, test). Pengguna ingin memanfaatkan waktu tunggu tersebut untuk bermain **PS5** secara santai di TV, tetapi tetap dapat menerima pemberitahuan dan mengambil keputusan (*approve/deny tool*, memilih opsi pertanyaan, melihat detail perubahan, atau membalas pertanyaan konfirmasi) **tanpa harus bolak-balik ke meja Mac Studio**.

Fokus utama UX yang diinginkan pengguna:
* **Controller-first visual pop-up di TV:** Saat bermain PS5, pop-up notifikasi asli PS5 muncul di layar TV dan dapat dibuka, dibaca detailnya, serta diputuskan langsung menggunakan **DualSense** (tanpa perlu perintah suara).
* **Freeform typing & diff viewer di iPhone 13:** Ketika keputusan membutuhkan mengetik kalimat bebas atau membaca *diff* kode yang panjang, pengguna melakukannya di **iPhone 13** yang menerima notifikasi *lock-screen* secara instan.
* **Zero-compromise gaming & 100% gratis:** Tetap bermain PS5 pada kualitas native penuh (**4K 120Hz HDR, 0 ms lag**) di **Toshiba VIDAA Smart TV**, tanpa kabel HDMI Mac→TV, tanpa hardware tambahan, dan **\$0/bulan**.

---

## 2. Goals, Non-Goals, & Anti-Goals

### Goals
1. **Satu Hub terpadu untuk 4 agent:** Mendukung Claude Code, OpenAI Codex CLI, Gemini CLI, dan Google Antigravity secara bersamaan lewat konfigurasi global hooks.
2. **Pop-up native di layar PS5 + kontrol DualSense:** Setiap permintaan keputusan memunculkan pop-up notifikasi asli PS5 di layar Toshiba TV yang dapat dibuka lewat tombol `PS` (Game Base) dan dibalas singkat via DualSense (`y`, `y!`, `n`, `a`, `1-4`, `d`, `i`, `s`).
3. **Full remote approve lintas 4 agent:** Mendukung persetujuan jarak jauh untuk keempat agent, termasuk jalur delegasi gatekeeper yang aman jika *spike* menunjukkan suatu agent tidak memiliki `PermissionRequest` hook murni.
4. **Handoff mulus ke iPhone 13 (HTTPS Web Push):** Semua permintaan tersedia real-time di Companion PWA di iPhone 13 via **Tailscale Serve (Free)** lengkap dengan *lock-screen push notification*, *diff viewer* berwarna, dan kolom ketik untuk pertanyaan/konfirmasi aktif.
5. **Sinkronisasi multi-kanal bebas konflik:** Keputusan bisa datang dari PS5, iPhone 13, atau lokal Mac Studio — respons valid pertama menang dan menyinkronkan kanal lainnya secara atomik.
6. **100% Gratis & Lokal:** Seluruh daemon, klasifikasi risiko, sanitasi, dan PWA berjalan lokal di Mac Studio M5 Max tanpa API berbayar.

### Non-Goals (v1)
* Tidak membangun aplikasi PS5 native (tidak dimungkinkan tanpa jailbreak/SDK resmi Sony).
* Tidak membuat *full terminal mirror* (streaming seluruh stdout terminal) di PS5; fokusnya adalah **Decision Inbox**.
* Tidak mendukung *voice pipeline* (Discord Voice / STT / TTS) pada v1.
* Tidak mendukung *detached session-resume* (`claude --resume`, `codex exec resume`, dll.) untuk mengirim prompt baru ke sesi yang sudah berhenti total tanpa pertanyaan (*non-question `Stop`* adalah notifikasi baca-saja di v1).

### Anti-Goals (Kegagalan Meski Secara Teknis Berjalan)
* **Membahayakan akun PSN utama pengguna** (menggunakan token `npsso` akun utama atau mengirim teks mirip URL ke chat PSN).
* **Auto-approve perintah berisiko sedang/tinggi secara diam-diam** akibat Hub crash, Hub mati (`off`), timeout, atau salah tekan satu huruf `y` di PS5.
* **Membekukan terminal Mac Studio** ketika pengguna sebenarnya sedang duduk membaca output di depan Mac saat PS5 dalam keadaan mati.
* **Membuat agent hang permanen** saat pengguna sedang *boss fight* (tidak merespons 5–10 menit).

---

## 3. Constraints & User Environment

* **Host Machine:** Mac Studio M5 Max (selalu menyala / *always awake*, macOS, Apple Silicon).
* **Konsol & Kontroler:** PS5 (firmware resmi/non-jailbreak, online) + DualSense controller.
* **TV:** Toshiba Smart TV dengan **VIDAA OS** (Linux tertutup; tidak mendukung sideload APK Android TV dan tidak memiliki Multi-View/PiP bawaan).
* **Pendamping Mobile:** **iPhone 13** (iOS) + **Tailscale (Free Tier)** terpasang di Mac Studio & iPhone 13 sebagai prasyarat resmi untuk HTTPS + iOS Safari Web Push *lock-screen*.
* **Anggaran:** **\$0/bulan**.
* **Stack Teknis *(Dipilih Pengguna: Rust A — 100% Pure Rust)*:**
  * **Single Native ARM64 Binary (`ps5-hub`):** Satu binary Rust untuk seluruh mode (`ps5-hub daemon`, `ps5-hub hook`, `ps5-hub approve/deny/mode/grants/pair/psn-auth`), memakai `tokio`, `axum` (REST + SSE), `rusqlite` (SQLite), `reqwest` + `governor` (Pure Rust PSN Client + rate limiter), `web-push` (`rustls` VAPID), dan `rust-embed` (aset statis PWA).
  * **Frontend iPhone 13 PWA:** HTML + CSS + Vanilla JS ringan yang di-embed langsung ke dalam binary Rust (zero Node/Python runtime di produksi).
* **Agent Target:**
  1. **Claude Code** (`~/.claude/settings.json`)
  2. **OpenAI Codex CLI** (`~/.codex/hooks.json`)
  3. **Gemini CLI** (`~/.gemini/settings.json`)
  4. **Google Antigravity** (`~/.gemini/config/hooks.json`)

---

## 4. Approaches Considered & Selected Approach

1. **Discord Voice Bot + DualSense Mute-as-PTT *(Ditolak)*:** Ergonomis hands-free & aman ToS, tetapi pengguna lebih memilih pop-up visual + kontrol tombol DualSense daripada suara.
2. **Android TV Interactive Overlay *(Ditolak)*:** Tidak kompatibel dengan Toshiba VIDAA OS.
3. **Mac Studio + `chiaki-ng` Native HUD Overlay *(Ditolak)*:** Pop-up paling mewah (0,1 dtk via shortcut DualSense), tetapi menurunkan PS5 ke 1080p 60fps + butuh kabel HDMI Mac→TV.
4. **HDMI 2 Auto-Switch via VIDAA MQTT + DualSense Multi-Device *(Ditolak)*:** Bukan pop-up transparan di atas game dan perlu switch Bluetooth ~3 detik + pindah HDMI setiap keputusan.
5. **`tiann/hapi` Wrapper + Antigravity Adapter *(Ditolak)*:** Memaksa peluncuran semua CLI lewat wrapper dan tetap butuh jalur terpisah untuk Antigravity.
6. **Universal Hook Hub + Native PS5 PSN Toast/Game Base (Pure Rust PSN Client, akun alt) + iPhone 13 PWA via Tailscale *(DIPILIH)*:**
   * Satu-satunya jalur yang memunculkan **pop-up visual asli PS5 di atas game 4K 120Hz murni** pada Toshiba VIDAA OS tanpa kabel HDMI ke TV, mencakup seluruh 4 agent secara seragam, dan berpasangan dengan iPhone 13 untuk diff & mengetik bebas.

---

## 5. High-Level Architecture

```mermaid
flowchart LR
    subgraph Agents["4 AI Agents di Mac Studio M5 Max"]
        C["Claude Code<br/>~/.claude/settings.json"]
        X["Codex CLI<br/>~/.codex/hooks.json"]
        G["Gemini CLI<br/>~/.gemini/settings.json"]
        A["Antigravity<br/>~/.gemini/config/hooks.json"]
    end

    subgraph Shim["Single Binary: ps5-hub hook (<5 ms)"]
        H["ps5-hub hook<br/>(Native-Fallback vs<br/>Fail-Closed Gatekeeper)"]
    end

    subgraph Hub["Single Binary: ps5-hub daemon (Pure Rust, 127.0.0.1:7788)"]
        Q["Decision Queue, Race Guard<br/>& Session Grants (rusqlite)"]
        R["Risk Classifier &<br/>Deterministic Summarizer"]
        SAN["PSN Plain-Text &<br/>URL/Secret Sanitizer"]
        API["axum REST + SSE + VAPID Push<br/>+ Embedded PWA Assets"]
        PSN["Pure Rust PSN Client Task<br/>(reqwest + governor, Alt Account)<br/>Zero-Idle Smart Polling"]
    end

    subgraph Channels["Kanal Keputusan (3-Way Sync)"]
        PWA["iPhone 13 Companion PWA<br/>via Tailscale Serve (HTTPS + Push)"]
        MAC["Mac Local Control<br/>localhost:7788 / ps5-hub CLI"]
    end

    C & X & G & A --> H
    H <-->|"HTTP POST + Long-Poll"| API
    API <--> Q
    Q --> R --> SAN
    SAN <-->|"In-Process Tokio Channel"| PSN
    API <-->|"Tailscale HTTPS + VAPID Push"| PWA
    API <--> MAC
    PSN <-->|"PSN HTTPS API (Alt -> Main)"| PS5["PS5 Native Pop-up &<br/>Game Base (DualSense)"]
```

---

## 6. Desain Komponen Detail

### 6.1. Unified Data Model, Race Guard & Session Grants

Semua event dari ke-4 agent dinormalisasi oleh Hub menjadi satu entitas `DecisionRequest`:

```typescript
type AgentKind = "claude" | "codex" | "gemini-cli" | "antigravity";
type DecisionKind = "tool_approval" | "user_question" | "turn_stop_question" | "turn_stop_info";
type RiskLevel = "LOW" | "MEDIUM" | "HIGH";
type RequestStatus = "PENDING" | "RESOLVED" | "EXPIRED" | "CANCELLED";

interface DecisionRequest {
  id: string;              // UUID internal
  shortId: number;         // Nomor antrean ringkas (#1, #2, ...) reset saat queue kosong & > 1 jam idle
  agent: AgentKind;
  kind: DecisionKind;
  sessionId: string;       // conversationId / session_id dari payload hook
  projectName: string;     // basename dari cwd / workspacePaths
  toolName?: string;       // mis. "Bash", "run_command", "edit_file", "AskUserQuestion"
  scopePattern?: string;   // pola ringkas untuk allow_session (mis. "npm test" atau workspace root)
  summary: string;         // 1 kalimat ringkas (sudah aman & pendek)
  detail: string;          // Command penuh / diff / pertanyaan lengkap untuk viewer iPhone & perintah 'd'
  options?: string[];      // Opsi pilihan bernomor (1..N) untuk user_question
  risk: RiskLevel;
  blocking: boolean;       // false khusus untuk turn_stop_info (read-only notification)
  createdAt: number;
  expiresAt: number;       // Default: createdAt + 540_000 ms (9 menit, di bawah timeout hook 600s)
  status: RequestStatus;
}

interface DecisionResponse {
  requestId: string;
  action: "allow" | "allow_session" | "deny" | "answer" | "continue" | "defer_local";
  selectedOption?: number; // 1-indexed untuk user_question
  text?: string;           // Alasan deny, jawaban bebas, atau instruksi lanjutan
  source: "ps5" | "iphone" | "mac_cli" | "session_grant" | "timeout";
  resolvedAt: number;
}
```

**Aturan Race Guard:**
* Transisi `PENDING → RESOLVED` dilakukan secara atomik di SQLite (`WHERE id = ? AND status = 'PENDING'`).
* Respons valid pertama (dari PS5, iPhone 13, atau lokal Mac Studio) langsung membangunkan *long-poll* HTTP milik `ps5-hub hook` dan menyiarkan pembaruan SSE ke iPhone 13 & dashboard lokal Mac.
* Jika permintaan diselesaikan dari **iPhone 13** atau **Mac Studio**, PSN Client Task segera menghentikan polling (bila antrean kosong) dan mengirim konfirmasi singkat `[OK #1 selesai via iPhone]` / `[OK #1 selesai di Mac]` ke chat PSN.

**Aturan `allow_session` (`a=Session`) *(Keputusan desain saya)*:**
* Ditegakkan **secara terpusat di Hub** (tabel SQLite `session_grants`) agar perilaku `a=Session` seragam di seluruh 4 agent tanpa bergantung pada perbedaan API native tiap agent.
* **Granularitas:** Memberi izin pada kunci `(agent, sessionId, toolName, scopePattern)` — untuk shell command berupa executable + subcommand utama (mis. `npm test`, `pytest`, `git commit`), dan untuk edit/tulis file berupa root workspace proyek tersebut.
* **Batas Keamanan Keras (Hard Safety Rule):** Semua permintaan berisiko **`HIGH` SELALU melewati (`bypass`) `session_grants`** dan tetap mewajibkan konfirmasi eksplisit (`y!` di PS5 atau tap konfirmasi di iPhone 13).
* Izin aktif dapat dilihat dan dicabut kapan saja dari PWA iPhone 13 maupun `ps5-hub grants`.

---

### 6.2. Mode Routing & Resolusi Lokal di Mac Studio

Hub memiliki 4 mode routing yang bisa diubah dari PWA iPhone 13 maupun CLI (`ps5-hub mode <mode>`):

* **`auto` *(default — Keputusan desain saya, diperbaiki dari review builder)*:**
  * Hub **HANYA** mencegat ke remote apabila **KEDUA syarat terpenuhi:**
    1. Mac Studio HID idle ≥ **20 detik** (`ioreg -c IOHIDSystem` `HIDIdleTime`), **DAN**
    2. Akun PSN utama pengguna terdeteksi **online / sedang bermain di PS5** (di-cache 60 detik oleh PSN Client Task, **hanya dicek saat ada event hook masuk**, bukan polling latar belakang).
  * Jika Anda sedang duduk di depan Mac (idle < 20 dtk) **atau** PS5 sedang **offline**, `auto` **tidak mencegat ke remote** sehingga terminal lokal tidak akan pernah mendadak membeku hanya karena Anda membaca output selama 25 detik!
* **`ps5`:** Paksa semua permintaan masuk ke PS5 + iPhone 13 (mengabaikan status idle Mac & kehadiran PS5 — berguna jika akun PSN Anda diset *Appear Offline*).
* **`iphone`:** Kirim langsung ke iPhone 13 saja (PSN mati total; berguna saat meninggalkan Mac tanpa menyalakan PS5).
* **`off`:** Tidak mengirim ke PS5 maupun iPhone 13 (langsung mengikuti jalur lokal Mac Studio).

**Menyelesaikan Request yang Sudah `PENDING` Saat Kembali ke Mac Studio *(Keputusan desain saya)*:**
* Karena `ps5-hub hook` memblokir secara sinkron saat menunggu respons remote, prompt terminal asli agent belum muncul selama status masih `PENDING`.
* Saat Anda kembali ke meja Mac Studio, ada **2 cara instan** yang bekerja seragam untuk semua 4 agent:
  1. Buka `http://127.0.0.1:7788` (UI PWA yang sama, 1 klik Approve/Deny) atau jalankan `ps5-hub inbox` / `ps5-hub approve <id>` / `ps5-hub deny <id>` di terminal.
  2. Khusus pada agent yang mendukung fallback prompt native (Claude Code `PermissionRequest`, Antigravity `PreToolUse` `"ask"`), tersedia aksi **`Hand off to Local`** (`ps5-hub local <id>`) yang mengembalikan `defer_local` agar dialog asli agent langsung muncul di layar Mac.

---

### 6.3. Klasifikasi Risiko, Summarizer & Sanitizer PSN

1. **Deterministic Risk Classifier *(Keputusan desain saya — 0 ms, 0 RAM LLM)*:**
   * **`HIGH`:** Command shell mengandung pola destruktif/irreversible (`rm -rf`, `git push --force`, `git reset --hard`, `sudo`, `chmod 777`, `DROP `, `DELETE FROM`, `curl ... | sh`, deploy/publish produksi, perubahan `.env`/kredensial/SSH key).
   * **`MEDIUM`:** Penulisan/edit file kode, eksekusi command shell umum (`npm install`, `git commit`, `git push`, `pytest`, `npm test`), pemanggilan MCP eksternal, serta semua `user_question`.
   * **`LOW`:** Pembacaan file, `git status`, `git diff`, `ls`, pencarian kode.
2. **PSN Plain-Text & URL/Secret Sanitizer (Wajib untuk setiap pesan keluar ke PSN):**
   * Masking token/secret umum (`sk-...`, `ghp_...`, `Bearer ...`, `API_KEY=...`, `TOKEN=...`).
   * **Netralisasi mutlak segala pola URL/link** untuk menghindari filter moderasi otomatis Sony:
     * Hapus skema `http://`, `https://`, `ws://`, `wss://`, `ftp://`.
     * Ubah pola `nama.tld` untuk TLD web umum (`.com`, `.net`, `.org`, `.io`, `.dev`, `.app`, `.gg`, `.co`, `.id`, `.ai`, `.xyz`, `.me`, `.tv`, `.sh`, `.ly`, serta IPv4 `x.x.x.x`) menjadi `nama [dot] tld` (nama file kode non-TLD seperti `auth.ts` tetap terbaca alami).
   * Potong pesan utama ke ≤ **240 karakter** agar ringkasan + daftar perintah tampil utuh di banner notifikasi PS5.

---

### 6.4. Universal Hook Subcommand (`ps5-hub hook`), Dua Model Keamanan, & Kontrak 4 Agent

Subcommand ringan (`ps5-hub hook --agent <agent> --event <event>`, startup < 5 ms karena binary Rust native) dipasang di konfigurasi global ke-4 agent.

#### Dua Model Keamanan Hook (Berdasarkan Keputusan Pengguna: 1A)
Untuk menjamin **Full Remote Approve di ke-4 agent** tanpa pernah melanggar Anti-Goal #3 (dilarang diam-diam auto-approve perintah berbahaya):

1. **Mode `native-preserving`** *(dipakai pada agent dengan hook yang bisa jatuh kembali ke prompt asli agent, mis. Claude Code `PermissionRequest` & Antigravity `PreToolUse` `"ask"`)*:
   * Saat mode `off`, Mac aktif / PS5 offline (di mode `auto`), Hub mati, atau request `EXPIRED` → `ps5-hub hook` mengembalikan sinyal fallback (`ask` / keluar kosong) sehingga **dialog konfirmasi asli agent di Mac tetap muncul secara normal**.
2. **Mode `delegated-gatekeeper`** *(dipakai pada agent mana pun yang berdasarkan hasil Spike #2 membutuhkan pelonggaran prompt bawaan agar hook `PreToolUse`/`BeforeTool` dapat meng-approve dari jarak jauh, mis. Gemini CLI / Codex CLI)*:
   * `ps5-hub hook` **TIDAK PERNAH diam-diam `exit 0` (auto-approve)** untuk risiko `MEDIUM` atau `HIGH` saat tidak ada persetujuan eksplisit!
   * Saat Hub dalam mode `off` atau pengguna sedang aktif di depan Mac (`auto` lokal):
     * Risiko `LOW` (read-only deterministik) → langsung `allow`.
     * Risiko `MEDIUM`/`HIGH` → `ps5-hub hook` memunculkan **dialog konfirmasi lokal macOS** (`osascript` / dialog native macOS) agar Anda tetap mengonfirmasi sebelum tool berjalan.
   * Saat Hub **crash/tidak terjangkau** atau request **timeout (`EXPIRED`)** → **fail-closed (`deny`)** dengan pesan jelas (*"PS5 Hub unreachable / approval timed out — blocked for safety"*), sehingga perintah destruktif tidak akan pernah tereksekusi tanpa izin!

#### Kontrak Integrasi per Agent

| Agent | File Konfigurasi Global | Event yang Dipasang | Kontrak Balik (`stdout` / exit code) | Dukungan `Stop` (v1) |
| :--- | :--- | :--- | :--- | :--- |
| **Claude Code** | `~/.claude/settings.json` | `PermissionRequest`, `PreToolUse` (matcher `AskUserQuestion`), `Stop` | • `PermissionRequest`: `hookSpecificOutput.decision` (`allow` / `deny`)<br/>• `AskUserQuestion`: `permissionDecision: "allow"` + `updatedInput.answers`<br/>• Timeout `600` dtk; `defer_local` → keluar kosong (prompt lokal) | • Jika ada pertanyaan/opsi: memblokir menunggu jawaban PS5/iPhone → `decision: "block"` + `reason` untuk lanjut<br/>• Jika selesai biasa: `turn_stop_info` (read-only, non-blocking) |
| **OpenAI Codex CLI** | `~/.codex/hooks.json` | `PermissionRequest`, `PreToolUse`, `Stop` | • Allow: exit `0` tanpa output<br/>• Deny: exit `0` + `{"decision":"block","reason":"..."}`<br/>• Timeout `600` dtk; bila Spike #2 perlu delegasi, aktifkan `delegated-gatekeeper` | • `turn_stop_info` (notifikasi baca-saja, non-blocking) |
| **Gemini CLI** | `~/.gemini/settings.json` | `BeforeTool`, `Notification`, `AfterAgent` | • `BeforeTool`: exit `0` (allow) / exit `2` + alasan di `stderr` (block)<br/>• Menggunakan mode **`delegated-gatekeeper`** bila dijalankan dengan approval delegated ke hook | • `turn_stop_info` (notifikasi baca-saja via `AfterAgent`, non-blocking) |
| **Google Antigravity** | `~/.gemini/config/hooks.json` | `PreToolUse` (matcher `run_command\|write_file\|edit_file\|ask_question\|mcp_.*`), `Stop` | • `PreToolUse` (camelCase protojson): `{"decision":"allow"}`, `{"decision":"deny","reason":"..."}`, atau `{"decision":"ask"}`<br/>• `ask_question`: di-intercept di `PreToolUse`, lalu mengembalikan `{"decision":"deny","reason":"User sudah menjawab via PS5/iPhone: <jawaban>. Lanjutkan langsung tanpa memanggil ask_question lagi."}`<br/>• Timeout `600` dtk | • Jika akhir transkrip mengandung pertanyaan/opsi: menunggu jawaban PS5/iPhone → `{"decision":"continue","reason":"<jawaban user>"}`<br/>• Jika selesai biasa: `turn_stop_info` (read-only, non-blocking) |

---

### 6.5. Pure Rust PSN Client Task (`reqwest` + `governor`)

Berjalan sebagai async background task di dalam proses `ps5-hub daemon` (in-process, tanpa IPC/sidecar Python), mengimplementasikan secara langsung **5 endpoint HTTPS PSN modern** (mengacu pada protokol referensi `psnawp`): (1) OAuth authorize dari `npsso`, (2) token exchange & refresh token, (3) cek presence akun utama, (4) kirim pesan grup chat (`POST`), dan (5) ambil 5 pesan terbaru grup chat (`GET`). *(Rencana kontingensi: bila Spike #1 menemukan perubahan protokol PSN yang tak terduga dan kompleks, trait `PsnTransport` di Rust disiapkan agar dapat dialihkan ke sidecar `psnawp-api` tanpa mengubah kode Hub.)*

1. **Isolasi Akun & Kredensial:**
   * Menggunakan **akun PSN alternatif (burner)** khusus bot yang berteman dengan akun PSN utama pengguna dalam 1 grup chat berdua (`group_id` di `~/.ps5-agent-hub/config.json`).
   * File token OAuth (`~/.ps5-agent-hub/psn_token.json`) disimpan dengan izin `0600` untuk menyimpan `access_token` + `refresh_token` + `expires_at` lintas restart.
   * Monitor masa berlaku refresh token (~60 hari): otomatis mengirim Web Push peringatan ke iPhone 13 & notifikasi macOS pada **hari ke-55** dengan panduan perintah `ps5-hub psn-auth` (~30 detik login manual di browser untuk paste kode `npsso` baru).
2. **Zero-Idle Smart Polling:**
   * `PENDING == 0` → **0 request/menit** ke PSN.
   * `PENDING >= 1` → kirim pesan ringkas ke grup chat, lalu mulai polling 5 pesan terbaru:
     * Menit 0–2: jeda acak `4–7 detik` (*jitter*).
     * Menit 2–9: *backoff* ke `12–15 detik`.
     * Segera berhenti saat `PENDING == 0`.
   * Wajib melewati token-bucket rate limiter `governor` (maksimal **300 req / 15 menit**, sama ketatnya dengan batas pengaman `psnawp`). Jika kena HTTP `429` atau error auth, task masuk *cooldown* otomatis dan seluruh notifikasi tetap mengalir ke iPhone 13 + menampilkan banner status PSN.
3. **Protokol Balasan Singkat DualSense di Game Base:**
   * Contoh pesan bot ke PS5:
     ```text
     [#1 Claude · MED · my-app]
     Run: npm test
     Balas: y=Allow | a=Session | n=Deny | d=Detail
     ```
     ```text
     [#2 Antigravity · Q · my-app]
     Pilih database?
     1) SQLite  2) Postgres  3) Redis
     Balas: 1-3 | d=Detail | i=Ketik di iPhone
     ```
   * Perintah balasan (case-insensitive, abaikan spasi):
     * `y` / `ya` / `ok` → Allow (`LOW`/`MEDIUM`). Untuk **`HIGH` risk**, bot menolak `y` tunggal dan membalas: `[! HIGH RISK] Balas 'y!' atau cek diff di iPhone 13`.
     * `y!` → Konfirmasi eksplisit untuk `HIGH` risk.
     * `a` → `allow_session` (dibatasi aturan Hub §6.1, tidak berlaku untuk `HIGH` risk).
     * `n` / `no` → Deny.
     * `1`–`4` → Memilih opsi bernomor.
     * `d` → Mengirim potongan detail/diff berikutnya (maks 240 karakter per pesan, disanitasi).
     * `i` → Mengirim ulang **Web Push prioritas tinggi** ke *lock screen* iPhone 13 agar langsung terbuka ke kartu tersebut.
     * `s` → Menampilkan daftar singkat seluruh antrean `PENDING`.
     * Prefix multi-antrean opsional: `2 y` (Allow `#2`), `1 n` (Deny `#1`). Tanpa prefix berlaku ke item `PENDING` tertua.

---

### 6.6. iPhone 13 Companion Web App (PWA + Tailscale HTTPS Web Push)

Disajikan langsung oleh Hub di Mac Studio M5 Max dan diekspos aman ke iPhone 13 melalui **Tailscale Serve** (`https://<mac-studio>.<tailnet>.ts.net` → `http://127.0.0.1:7788`):

* **Autentikasi & Push (100% Gratis, Zero Cert Hassle):**
  * Tailscale Serve menyediakan sertifikat HTTPS tepercaya secara otomatis sehingga **iOS Safari Web Push (VAPID, PWA *Add to Home Screen*)** bekerja penuh di *lock screen* iPhone 13 (untuk semua permintaan `PENDING`, handoff `i` dari PS5, mode `iphone`, dan pengingat token hari ke-55).
  * Pairing sekali pakai via QR code di terminal Mac Studio (`ps5-hub pair`) yang menerbitkan `HttpOnly` session cookie + token lokal.
  * Akses LAN murni (`http://<mac-studio.local>:7788`) tetap tersedia untuk uji coba cepat tanpa *background push*.
* **Fitur Utama UI Mobile-First:**
  1. **Decision Inbox Real-Time (SSE):** Kartu per permintaan dengan badge agent (`Claude`, `Codex`, `Gemini`, `Antigravity`), badge risiko (`LOW`/`MED`/`HIGH`), dan *countdown timer*.
  2. **Diff & Command Viewer:** Monospace dengan *diff highlighting* hijau/merah dan tombol *copy*.
  3. **Aksi Cepat + Kotak Ketik Bebas:** Tombol `Approve`, `Allow Session`, `Deny` (dengan alasan opsional), tombol pilihan `1..N`, serta **kolom ketik bebas** khusus untuk `user_question` dan `turn_stop_question` (kartu `turn_stop_info` ditampilkan *read-only* tanpa kolom ketik).
  4. **Control & Health Bar:** Switcher mode (`Auto` / `PS5` / `iPhone` / `Off`), daftar & pencabutan `session_grants`, indikator status PSN Client Task + sisa hari token `npsso`, serta riwayat 20 keputusan terakhir.

---

## 7. Operasional & Keamanan Lokal

* **Auto-Start:** Subcommand `ps5-hub service install` menghasilkan dan memasang `launchd` LaunchAgent (`~/Library/LaunchAgents/io.ps5agenthub.daemon.plist`) secara dinamis menggunakan path user aktif (tanpa username hardcoded).
* **Penyimpanan Lokal:** Semua state, SQLite DB, kunci VAPID, log, dan token berada di direktori konfigurasi standar user (`~/.config/ps5-agent-hub/` atau `$PS5_HUB_HOME`) dengan izin direktori `0700` dan file sensitif `0600`.
* **Prinsip Privasi:** Kode/diff mentah **tidak pernah** dikirim penuh ke server PSN — hanya ringkasan 1 baris yang sudah disanitasi. Diff lengkap hanya mengalir lewat jaringan Tailscale terenkripsi privat antara host dan perangkat mobile.

---

## 8. Arsitektur & Standar Open Source *(Dipilih Pengguna)*

Agar proyek ini siap dipublikasikan sebagai **proyek open-source yang bersih, aman, dan mudah dikontribusikan oleh developer lain**:

1. **Zero Hardcoded Data & Setup Wizard Otomatis:**
   * Tidak ada PSN ID, `group_id`, hostname Tailscale, atau path user pribadi yang di-hardcode di mana pun.
   * Dilengkapi wizard CLI `ps5-hub init`, `ps5-hub psn-auth`, `ps5-hub pair`, serta `ps5-hub install-hooks` / `ps5-hub uninstall-hooks` yang **menggabungkan/menghapus entri hook secara aman** (otomatis membuat backup `.bak` agar tidak menimpa hook milik user lain!).
2. **Ekstensibilitas Trait (Mudah Terima PR Komunitas):**
   * **`trait DecisionChannel`:** v1 mengimplementasikan `PsnChannel` dan `WebPushPwaChannel`; kontributor dapat dengan mudah menambah kanal lain (Discord Voice, Android TV `PiPup`, Telegram, ntfy) tanpa menyentuh inti Hub.
   * **`trait AgentAdapter`:** v1 mendukung `claude`, `codex`, `gemini-cli`, dan `antigravity`; kontributor dapat menambah agent lain (OpenCode, Cursor, Aider) cukup dengan 1 file adapter.
   * **Isolasi Modul `platform`:** Kode spesifik macOS (`HIDIdleTime` via `ioreg`, dialog lokal `osascript`, `launchd`) diisolasi di `src/platform/macos.rs` agar dukungan Linux (`systemd` / Wayland / X11) mudah ditambahkan oleh komunitas.
3. **Lisensi, Disclaimer & Pengaman Komunitas:**
   * **Lisensi:** **MIT License** *(pilihan default saya — bebas diubah ke Apache-2.0 jika Anda prefer)*.
   * **Bahasa Repositori:** Kode, komentar, `README.md`, dan dokumen kontribusi ditulis dalam **Bahasa Inggris** agar mudah diadopsi global, sedangkan bahasa teks pesan PS5 & UI PWA dapat dikonfigurasi (`lang = "en" | "id"`).
   * **Disclaimer & Safety Guardrail Non-Bypassable:** `README.md` dan `ps5-hub psn-auth` wajib menampilkan peringatan jelas untuk **hanya memakai akun PSN sekunder (burner)**, menyertakan *trademark notice* (*tidak berafiliasi dengan Sony, Anthropic, OpenAI, maupun Google*), dan mengunci rate limiter `governor` serta URL/secret sanitizer secara default.
4. **Kelengkapan Repositori OSS:**
   * `README.md` (diagram arsitektur, quickstart, panduan burner PSN + Tailscale Serve), `LICENSE`, `CONTRIBUTING.md`, `SECURITY.md`, `.gitignore`, dan **GitHub Actions CI** (`cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test`).

---

## 9. Daftar Keputusan Desain Saya (Mohon Cek Saat Membaca)

Selain pilihan eksplisit Anda (`1A`, `2A`, `3A`, Opsi 3 PSN + iPhone 13, 4 agent, 100% gratis, **Rust A**, **Open Source**), berikut **keputusan default yang saya tetapkan** agar desain utuh dan siap dipakai publik:

1. **Mode `auto` hanya mencegat jika host idle ≥ 20 detik DAN PS5 sedang online** — mencegah terminal lokal membeku saat Anda membaca output sementara PS5 mati.
2. **Resolusi lokal saat kembali ke Mac** via `http://127.0.0.1:7788` + CLI `ps5-hub` (plus aksi `Hand off to Local` pada agent yang mendukung `ask`/`defer_local`).
3. **`allow_session` (`a=Session`) dikelola terpusat di Hub (SQLite)** per `(agent, sessionId, toolName, scopePattern)` dengan aturan keras **`HIGH` risk selalu wajib konfirmasi ulang** (`y!` / mobile).
4. **Risk Classifier & Summarizer deterministik berbasis aturan** (0 ms, 0 beban RAM LLM) sebagai default v1.
5. **Pengaman `y!` untuk risiko `HIGH` di PS5** agar salah pencet `y` tidak pernah mengeksekusi perintah destruktif.
6. **Paket Open Source:** Nama kerja **`ps5-agent-hub`**, lisensi **MIT**, kode/dokumentasi repositori dalam **Bahasa Inggris** dengan pilihan bahasa pesan/UI **`en` & `id`**.

---

## 10. Hal yang Diserahkan ke Tahap Implementasi / Planning

* Struktur modul Cargo di `/Users/ibnutoriq/.gemini/antigravity/scratch/ps5-agent-hub`, pemilihan versi crate (`axum`, `rusqlite`, `reqwest`, `governor`, `web-push`, `rust-embed`, `clap`, `dirs`), skema migrasi SQLite, template `launchd`, GitHub Actions CI, dan *test suite* otomatis (mock `DecisionChannel` + mock `PsnTransport` + mock 4 agent hook payload).
* **2 Spike Verifikasi Wajib di Awal Rencana Implementasi** sebelum merakit integrasi penuh:
  1. **Spike PSN (Pure Rust):** Uji live 5 endpoint HTTPS PSN (OAuth `npsso`, refresh token, presence, send message, get conversation) memakai akun PSN alt. Jika protokol PSN ternyata berubah kompleks, fallback cepat ke trait `PsnTransport` via sidecar Python `psnawp-api`.
  2. **Spike Hooks 4 Agent:** Uji live `PreToolUse` / `PermissionRequest` / `BeforeTool` / `Stop` di Mac Studio ini untuk memastikan agent mana yang masuk mode `native-preserving` dan mana yang butuh mode `delegated-gatekeeper`.
