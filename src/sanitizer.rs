use crate::model::{DecisionKind, DecisionRequest, Lang, RiskLevel};

pub const PSN_MAX_CHARS: usize = 240;

const URL_SCHEMES: &[&str] = &["https://", "http://", "wss://", "ws://", "ftp://"];

const WEB_TLDS: &[&str] = &[
    "com", "net", "org", "io", "dev", "app", "gg", "co", "id", "ai", "xyz", "me", "tv", "sh", "ly",
];

const SECRET_PREFIXES: &[(&str, usize)] = &[
    ("github_pat_", 18),
    ("sk_live_", 14),
    ("sk_test_", 14),
    ("pk_live_", 14),
    ("pk_test_", 14),
    ("sk-ant-", 14),
    ("glpat-", 12),
    ("xoxb-", 12),
    ("xoxp-", 12),
    ("xoxa-", 12),
    ("xoxr-", 12),
    ("ghp_", 12),
    ("gho_", 12),
    ("ghu_", 12),
    ("ghs_", 12),
    ("ghr_", 12),
    ("npm_", 12),
    ("AIza", 20),
    ("AKIA", 16),
    ("sk-", 12),
];

const SECRET_KEY_KEYWORDS: &[&str] = &[
    "api_key",
    "apikey",
    "secret",
    "token",
    "password",
    "passwd",
    "private_key",
    "access_key",
    "client_secret",
    "npsso",
    "cookie",
];

pub fn sanitize_for_psn(input: &str) -> String {
    let cleaned = normalize_plain_text(input);
    let masked = mask_secrets(&cleaned);
    let no_schemes = strip_url_schemes(&masked);
    let no_ipv4 = neutralize_ipv4(&no_schemes);
    neutralize_web_tlds(&no_ipv4)
}

pub fn format_psn_prompt(req: &DecisionRequest, lang: Lang) -> String {
    let project = truncate_chars(&sanitize_for_psn(&req.project_name), 28);
    let header = format!(
        "[#{} {} {}] {}",
        req.short_id,
        req.agent.display_name(),
        req.risk.short_label(),
        project
    );

    let has_valid_scope = req
        .scope_pattern
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());

    let footer = match req.kind {
        DecisionKind::ToolApproval => match (lang, req.risk, has_valid_scope) {
            (Lang::En, RiskLevel::High, _) => format!(
                "Reply: y!{} / n{} / d{} / i{}",
                req.short_id, req.short_id, req.short_id, req.short_id
            ),
            (Lang::En, _, true) => format!(
                "Reply: y{} / a{} / n{} / d{}",
                req.short_id, req.short_id, req.short_id, req.short_id
            ),
            (Lang::En, _, false) => format!(
                "Reply: y{} / n{} / d{} / i{}",
                req.short_id, req.short_id, req.short_id, req.short_id
            ),
            (Lang::Id, RiskLevel::High, _) => format!(
                "Balas: y!{} / n{} / d{} / i{}",
                req.short_id, req.short_id, req.short_id, req.short_id
            ),
            (Lang::Id, _, true) => format!(
                "Balas: y{} / a{} / n{} / d{}",
                req.short_id, req.short_id, req.short_id, req.short_id
            ),
            (Lang::Id, _, false) => format!(
                "Balas: y{} / n{} / d{} / i{}",
                req.short_id, req.short_id, req.short_id, req.short_id
            ),
        },
        DecisionKind::UserQuestion => {
            if let Some(opts) = req.options.as_ref().filter(|o| !o.is_empty()) {
                match lang {
                    Lang::En => format!(
                        "Reply: #{} 1-{} / d{} / i{}",
                        req.short_id,
                        opts.len(),
                        req.short_id,
                        req.short_id
                    ),
                    Lang::Id => format!(
                        "Balas: #{} 1-{} / d{} / i{}",
                        req.short_id,
                        opts.len(),
                        req.short_id,
                        req.short_id
                    ),
                }
            } else {
                match lang {
                    Lang::En => format!("Reply: d{} / i{} (mobile)", req.short_id, req.short_id),
                    Lang::Id => format!("Balas: d{} / i{} (HP)", req.short_id, req.short_id),
                }
            }
        }
        DecisionKind::TurnStopQuestion => {
            if let Some(opts) = req.options.as_ref().filter(|o| !o.is_empty()) {
                match lang {
                    Lang::En => format!(
                        "Reply: #{} 1-{} / d{} / i{}",
                        req.short_id,
                        opts.len(),
                        req.short_id,
                        req.short_id
                    ),
                    Lang::Id => format!(
                        "Balas: #{} 1-{} / d{} / i{}",
                        req.short_id,
                        opts.len(),
                        req.short_id,
                        req.short_id
                    ),
                }
            } else {
                match lang {
                    Lang::En => format!(
                        "Reply: y{} / n{} / d{} / i{}",
                        req.short_id, req.short_id, req.short_id, req.short_id
                    ),
                    Lang::Id => format!(
                        "Balas: y{} / n{} / d{} / i{}",
                        req.short_id, req.short_id, req.short_id, req.short_id
                    ),
                }
            }
        }
        DecisionKind::TurnStopInfo => match lang {
            Lang::En => "Info only (details on mobile)".to_string(),
            Lang::Id => "Info saja (rincian di HP)".to_string(),
        },
    };

    let mut body = sanitize_for_psn(&req.summary).replace('\n', " ");
    if let Some(opts) = req.options.as_ref().filter(|o| !o.is_empty()) {
        let formatted_opts: Vec<String> = opts
            .iter()
            .enumerate()
            .map(|(i, opt)| format!("{}) {}", i + 1, sanitize_for_psn(opt).replace('\n', " ")))
            .collect();
        if !body.is_empty() {
            body.push_str(" | ");
        }
        body.push_str(&formatted_opts.join(" | "));
    }

    let header_len = header.chars().count();
    let footer_len = footer.chars().count();
    // 2 newlines separating header, body, and footer
    let overhead = header_len + footer_len + 2;
    let body_budget = PSN_MAX_CHARS.saturating_sub(overhead);

    let combined = if body_budget == 0 || body.is_empty() {
        format!("{header}\n{footer}")
    } else {
        let trimmed_body = truncate_chars(body.trim(), body_budget);
        format!("{header}\n{trimmed_body}\n{footer}")
    };

    truncate_chars(&combined, PSN_MAX_CHARS)
}

pub fn chunk_psn_detail(detail: &str, chunk_index: usize, lang: Lang) -> Option<String> {
    let sanitized = sanitize_for_psn(detail)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" ");

    if sanitized.is_empty() {
        return None;
    }

    // Reserve up to 20 chars for "[Rincian 999/999] " so every chunk stays <= 240 chars.
    let payload_limit = PSN_MAX_CHARS - 20;
    let chunks = split_into_char_chunks(&sanitized, payload_limit);
    let total = chunks.len();
    let body = chunks.get(chunk_index)?;

    let prefix = match lang {
        Lang::En => format!("[Detail {}/{}] ", chunk_index + 1, total),
        Lang::Id => format!("[Rincian {}/{}] ", chunk_index + 1, total),
    };

    Some(truncate_chars(&format!("{prefix}{body}"), PSN_MAX_CHARS))
}

fn normalize_plain_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push('\n');
            }
            '\n' => out.push('\n'),
            '\t' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn mask_secrets(input: &str) -> String {
    let pass1 = mask_bearer_tokens(input);
    let pass2 = mask_key_value_secrets(&pass1);
    mask_prefixed_tokens(&pass2)
}

fn mask_bearer_tokens(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if prev_ok
            && i + 7 <= bytes.len()
            && bytes[i..i + 6].eq_ignore_ascii_case(b"bearer")
            && bytes[i + 6].is_ascii_whitespace()
        {
            let mut ws_end = i + 6;
            while ws_end < bytes.len() && bytes[ws_end] == b' ' {
                ws_end += 1;
            }
            let tok_start = ws_end;
            let mut tok_end = tok_start;
            while tok_end < bytes.len() && !is_secret_delimiter(bytes[tok_end]) {
                tok_end += 1;
            }
            if tok_end.saturating_sub(tok_start) >= 4 {
                out.push_str(&input[i..tok_start]);
                out.push_str("[REDACTED]");
                i = tok_end;
                continue;
            }
        }

        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn mask_key_value_secrets(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let prev_ok = i == 0 || is_key_boundary(bytes[i - 1]);
        if prev_ok && bytes[i].is_ascii_alphabetic() {
            let key_start = i;
            let mut key_end = i;
            while key_end < bytes.len()
                && (bytes[key_end].is_ascii_alphanumeric()
                    || bytes[key_end] == b'_'
                    || bytes[key_end] == b'-')
            {
                key_end += 1;
            }

            let key = &input[key_start..key_end];
            if is_secret_key_name(key) && key_end < bytes.len() && bytes[key_end] == b'=' {
                let val_start = key_end + 1;
                let mut val_end = val_start;
                if val_start < bytes.len()
                    && (bytes[val_start] == b'"' || bytes[val_start] == b'\'')
                {
                    let quote = bytes[val_start];
                    val_end = val_start + 1;
                    while val_end < bytes.len() && bytes[val_end] != quote {
                        val_end += 1;
                    }
                    if val_end < bytes.len() {
                        val_end += 1;
                    }
                } else {
                    while val_end < bytes.len() && !is_kv_value_delimiter(bytes[val_end]) {
                        val_end += 1;
                    }
                }

                let val = &input[val_start..val_end];
                if !val.is_empty() && val != "[REDACTED]" {
                    out.push_str(key);
                    out.push_str("=[REDACTED]");
                    i = val_end;
                    continue;
                }
            }
        }

        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn mask_prefixed_tokens(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let prev_ok = i == 0 || is_token_boundary(bytes[i - 1]);
        if prev_ok {
            if let Some(end) = match_prefixed_secret(input, i) {
                out.push_str("[REDACTED]");
                i = end;
                continue;
            }
        }

        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn match_prefixed_secret(input: &str, start: usize) -> Option<usize> {
    let slice = &input[start..];
    let bytes = input.as_bytes();

    // JWT token: eyJ... containing at least one '.' and length >= 20
    if slice.starts_with("eyJ") {
        let mut end = start;
        while end < bytes.len() && !is_secret_delimiter(bytes[end]) {
            end += 1;
        }
        let tok = &input[start..end];
        if tok.len() >= 20 && tok.contains('.') {
            return Some(end);
        }
    }

    for &(prefix, min_len) in SECRET_PREFIXES {
        if slice.starts_with(prefix) {
            let mut end = start + prefix.len();
            while end < bytes.len() && !is_secret_delimiter(bytes[end]) {
                end += 1;
            }
            if end - start >= min_len {
                return Some(end);
            }
        }
    }

    None
}

fn is_secret_key_name(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SECRET_KEY_KEYWORDS.iter().any(|kw| lower.contains(kw))
}

fn is_key_boundary(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'?' | b'&' | b';' | b',' | b'"' | b'\'' | b'(' | b'[' | b'{' | b'='
        )
}

fn is_token_boundary(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'=' | b':' | b'"' | b'\'' | b'(' | b'[' | b'{' | b',' | b';' | b'?' | b'&'
        )
}

fn is_secret_delimiter(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'"' | b'\'' | b',' | b';' | b')' | b']' | b'}' | b'>' | b'&'
        )
}

fn is_kv_value_delimiter(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'"' | b'\'' | b',' | b';' | b')' | b']' | b'}' | b'>' | b'&'
        )
}

fn strip_url_schemes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < input.len() {
        let rest = &input[i..];
        let mut matched = None;
        for &scheme in URL_SCHEMES {
            if rest.len() >= scheme.len()
                && rest.as_bytes()[..scheme.len()].eq_ignore_ascii_case(scheme.as_bytes())
            {
                matched = Some(scheme.len());
                break;
            }
        }

        if let Some(len) = matched {
            i += len;
            continue;
        }

        let ch = rest.chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn neutralize_ipv4(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let prev_ok = i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'.');
        if prev_ok && bytes[i].is_ascii_digit() {
            if let Some((end, octets)) = parse_ipv4_at(input, i) {
                let next_ok = end == bytes.len()
                    || (!bytes[end].is_ascii_alphanumeric() && bytes[end] != b'.');
                if next_ok {
                    out.push_str(&octets.join(" [dot] "));
                    i = end;
                    continue;
                }
            }
        }

        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn parse_ipv4_at(input: &str, start: usize) -> Option<(usize, [&str; 4])> {
    let bytes = input.as_bytes();
    let mut pos = start;
    let mut octets = [""; 4];

    for (idx, slot) in octets.iter_mut().enumerate() {
        let oct_start = pos;
        let mut digits = 0;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() && digits < 3 {
            pos += 1;
            digits += 1;
        }
        if digits == 0 {
            return None;
        }
        let s = &input[oct_start..pos];
        let val: u16 = s.parse().ok()?;
        if val > 255 {
            return None;
        }
        *slot = s;

        if idx < 3 {
            if pos >= bytes.len() || bytes[pos] != b'.' {
                return None;
            }
            pos += 1;
        }
    }

    Some((pos, octets))
}

fn neutralize_web_tlds(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'.'
            && i > 0
            && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'-')
        {
            let tld_start = i + 1;
            let mut tld_end = tld_start;
            while tld_end < bytes.len() && bytes[tld_end].is_ascii_alphabetic() {
                tld_end += 1;
            }

            if tld_end > tld_start {
                let next_ok = tld_end == bytes.len()
                    || (!bytes[tld_end].is_ascii_alphanumeric() && bytes[tld_end] != b'_');
                let candidate = &input[tld_start..tld_end];
                if next_ok
                    && WEB_TLDS
                        .iter()
                        .any(|tld| candidate.eq_ignore_ascii_case(tld))
                {
                    out.push_str(" [dot] ");
                    out.push_str(candidate);
                    i = tld_end;
                    continue;
                }
            }
        }

        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn truncate_chars(input: &str, max_chars: usize) -> String {
    if input.chars().count() <= max_chars {
        return input.to_string();
    }
    if max_chars <= 3 {
        return input.chars().take(max_chars).collect();
    }
    let prefix: String = input.chars().take(max_chars - 3).collect();
    format!("{prefix}...")
}

fn split_into_char_chunks(input: &str, max_chars: usize) -> Vec<String> {
    if max_chars == 0 {
        return Vec::new();
    }

    let chars: Vec<char> = input.chars().collect();
    let mut chunks = Vec::new();
    let mut start = 0;

    while start < chars.len() {
        while start < chars.len() && chars[start].is_whitespace() {
            start += 1;
        }
        if start >= chars.len() {
            break;
        }

        let hard_end = (start + max_chars).min(chars.len());
        let mut end = hard_end;

        if hard_end < chars.len() {
            let min_break = start + (max_chars / 2);
            for idx in (min_break..hard_end).rev() {
                if chars[idx].is_whitespace() {
                    end = idx;
                    break;
                }
            }
        }

        let chunk: String = chars[start..end].iter().collect();
        let trimmed = chunk.trim();
        if !trimmed.is_empty() {
            chunks.push(trimmed.to_string());
        }

        start = end;
    }

    chunks
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AgentKind, DecisionKind, RequestStatus, RiskLevel};

    #[test]
    fn sanitize_neutralizes_urls_tlds_ipv4_and_secrets() {
        let url_out = sanitize_for_psn("Call https://api.example.com/v1 and ws://live.app.io/feed");
        assert!(!url_out.contains("https://"), "got: {url_out}");
        assert!(!url_out.contains("ws://"), "got: {url_out}");
        assert!(url_out.contains(" [dot] com"), "got: {url_out}");
        assert!(url_out.contains(" [dot] io"), "got: {url_out}");

        let ip_out = sanitize_for_psn("Connect to 192.168.1.50:8080 or 10.0.0.1");
        assert!(!ip_out.contains("192.168.1.50"), "got: {ip_out}");
        assert!(
            ip_out.contains("192 [dot] 168 [dot] 1 [dot] 50:8080"),
            "got: {ip_out}"
        );
        assert!(
            ip_out.contains("10 [dot] 0 [dot] 0 [dot] 1"),
            "got: {ip_out}"
        );

        let secret_out = sanitize_for_psn(
            "key=sk-abc12345678901234567890 token=ghp_1234567890abcdef1234567890 Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig API_KEY=secret123 TOKEN=my_secret_tok",
        );
        assert!(
            !secret_out.contains("sk-abc12345678901234567890"),
            "got: {secret_out}"
        );
        assert!(
            !secret_out.contains("ghp_1234567890abcdef1234567890"),
            "got: {secret_out}"
        );
        assert!(
            !secret_out.contains("eyJhbGciOiJIUzI1NiJ9"),
            "got: {secret_out}"
        );
        assert!(!secret_out.contains("secret123"), "got: {secret_out}");
        assert!(!secret_out.contains("my_secret_tok"), "got: {secret_out}");
        assert!(secret_out.contains("[REDACTED]"), "got: {secret_out}");

        // Non-web code filenames remain readable
        let code_out = sanitize_for_psn("Edit src/auth.ts and src/main.rs plus Cargo.toml");
        assert!(code_out.contains("src/auth.ts"), "got: {code_out}");
        assert!(code_out.contains("src/main.rs"), "got: {code_out}");
        assert!(code_out.contains("Cargo.toml"), "got: {code_out}");

        // Web TLDs neutralized
        let tld_out = sanitize_for_psn(
            "Check foo.net bar.org baz.dev qux.app play.gg site.co web.id bot.ai x.xyz y.me z.tv run.sh bit.ly",
        );
        for tld in [
            "net", "org", "dev", "app", "gg", "co", "id", "ai", "xyz", "me", "tv", "sh", "ly",
        ] {
            assert!(
                tld_out.contains(&format!(" [dot] {tld}")),
                "expected ' [dot] {tld}' in: {tld_out}"
            );
        }
    }

    #[test]
    fn format_psn_prompt_and_chunker_utf8_safe_under_240_chars() {
        let long_summary = format!(
            "🚀 Jalankan pengujian integrasi untuk layanan pembayaran https://api.toko.id/v2 dengan pesan panjang: {}",
            "Halo dunia 🎮🔥 — pengujian karakter multi-byte bahasa Indonesia! ".repeat(10)
        );
        let long_detail = format!(
            "Detail perintah 🛠️ https://staging.example.com/hook?token=API_KEY=supersecret999 pada 192.168.1.50:8080\n{}",
            "Baris log penting ✅ dengan emoji 🚀 dan teks panjang bahasa Indonesia untuk paginasi. "
                .repeat(12)
        );

        let req = DecisionRequest {
            id: "req-utf8".to_string(),
            short_id: 7,
            agent: AgentKind::Claude,
            kind: DecisionKind::ToolApproval,
            session_id: "sess-1".to_string(),
            project_name: "pembayaran-app 🚀".to_string(),
            tool_name: Some("Bash".to_string()),
            scope_pattern: Some("cargo test".to_string()),
            summary: long_summary,
            detail: long_detail.clone(),
            options: None,
            risk: RiskLevel::Medium,
            blocking: true,
            created_at: 1_700_000_000_000,
            expires_at: 1_700_000_540_000,
            status: RequestStatus::Pending,
        };

        for lang in [Lang::En, Lang::Id] {
            let prompt = format_psn_prompt(&req, lang);
            assert!(
                prompt.chars().count() <= 240,
                "prompt exceeded 240 chars ({}): {prompt}",
                prompt.chars().count()
            );
            assert!(!prompt.contains("https://"), "url not sanitized: {prompt}");
            assert!(prompt.contains("#7"), "short_id missing: {prompt}");
            match lang {
                Lang::En => assert!(prompt.contains("Reply:"), "missing EN hint: {prompt}"),
                Lang::Id => assert!(prompt.contains("Balas:"), "missing ID hint: {prompt}"),
            }

            let mut chunks = Vec::new();
            let mut idx = 0;
            while let Some(chunk) = chunk_psn_detail(&long_detail, idx, lang) {
                assert!(
                    chunk.chars().count() <= 240,
                    "chunk {idx} exceeded 240 chars ({}): {chunk}",
                    chunk.chars().count()
                );
                assert!(
                    !chunk.contains("https://"),
                    "url not sanitized in chunk: {chunk}"
                );
                assert!(
                    !chunk.contains("supersecret999"),
                    "secret leaked in chunk: {chunk}"
                );
                assert!(
                    !chunk.contains("192.168.1.50"),
                    "ipv4 not neutralized in chunk: {chunk}"
                );
                chunks.push(chunk);
                idx += 1;
                assert!(idx < 50, "infinite pagination loop detected");
            }
            assert!(
                chunks.len() >= 2,
                "expected multiple chunks for long detail, got {}",
                chunks.len()
            );
            assert!(chunk_psn_detail(&long_detail, chunks.len(), lang).is_none());
        }
    }

    #[test]
    fn high_risk_prompt_omits_allow_session_hint() {
        let req = DecisionRequest {
            id: "req-high".to_string(),
            short_id: 3,
            agent: AgentKind::Codex,
            kind: DecisionKind::ToolApproval,
            session_id: "sess-1".to_string(),
            project_name: "infra".to_string(),
            tool_name: Some("Bash".to_string()),
            scope_pattern: None,
            summary: "Run: rm -rf ./build".to_string(),
            detail: "rm -rf ./build".to_string(),
            options: None,
            risk: RiskLevel::High,
            blocking: true,
            created_at: 1_700_000_000_000,
            expires_at: 1_700_000_540_000,
            status: RequestStatus::Pending,
        };

        let en = format_psn_prompt(&req, Lang::En);
        assert!(en.chars().count() <= 240);
        assert!(en.contains("HIGH"));
        assert!(
            en.ends_with("Reply: y!3 / n3 / d3 / i3"),
            "HIGH risk EN footer mismatch: {en}"
        );
        assert!(
            !en.contains("a3") && !en.contains("a#"),
            "HIGH risk should not suggest allow-session: {en}"
        );

        let id = format_psn_prompt(&req, Lang::Id);
        assert!(id.chars().count() <= 240);
        assert!(
            id.ends_with("Balas: y!3 / n3 / d3 / i3"),
            "HIGH risk ID footer mismatch: {id}"
        );
        assert!(
            !id.contains("a3") && !id.contains("a#"),
            "HIGH risk should not suggest allow-session: {id}"
        );
    }

    #[test]
    fn psn_prompt_footers_pin_every_decision_kind_and_language() {
        let base = DecisionRequest {
            id: "req-footer".to_string(),
            short_id: 4,
            agent: AgentKind::Claude,
            kind: DecisionKind::ToolApproval,
            session_id: "sess-1".to_string(),
            project_name: "demo".to_string(),
            tool_name: Some("Bash".to_string()),
            scope_pattern: Some("npm test".to_string()),
            summary: "Run: npm test".to_string(),
            detail: "npm test".to_string(),
            options: None,
            risk: RiskLevel::Medium,
            blocking: true,
            created_at: 1_700_000_000_000,
            expires_at: 1_700_000_540_000,
            status: RequestStatus::Pending,
        };

        // 1. Scoped MEDIUM ToolApproval
        assert!(format_psn_prompt(&base, Lang::En).ends_with("Reply: y4 / a4 / n4 / d4"));
        assert!(format_psn_prompt(&base, Lang::Id).ends_with("Balas: y4 / a4 / n4 / d4"));

        // 2. Unscoped MEDIUM ToolApproval omits `a4`
        let mut unscoped = base.clone();
        unscoped.scope_pattern = None;
        assert!(format_psn_prompt(&unscoped, Lang::En).ends_with("Reply: y4 / n4 / d4 / i4"));
        assert!(format_psn_prompt(&unscoped, Lang::Id).ends_with("Balas: y4 / n4 / d4 / i4"));

        // 3. UserQuestion with options
        let mut uq_opts = base.clone();
        uq_opts.kind = DecisionKind::UserQuestion;
        uq_opts.options = Some(vec![
            "A".into(),
            "B".into(),
            "C".into(),
            "D".into(),
            "E".into(),
        ]);
        assert!(format_psn_prompt(&uq_opts, Lang::En).ends_with("Reply: #4 1-5 / d4 / i4"));
        assert!(format_psn_prompt(&uq_opts, Lang::Id).ends_with("Balas: #4 1-5 / d4 / i4"));

        // 4. UserQuestion without options
        let mut uq_free = base.clone();
        uq_free.kind = DecisionKind::UserQuestion;
        uq_free.options = None;
        assert!(format_psn_prompt(&uq_free, Lang::En).ends_with("Reply: d4 / i4 (mobile)"));
        assert!(format_psn_prompt(&uq_free, Lang::Id).ends_with("Balas: d4 / i4 (HP)"));

        // 5. TurnStopQuestion with options
        let mut tsq_opts = base.clone();
        tsq_opts.kind = DecisionKind::TurnStopQuestion;
        tsq_opts.options = Some(vec!["Ship".into(), "Wait".into()]);
        assert!(format_psn_prompt(&tsq_opts, Lang::En).ends_with("Reply: #4 1-2 / d4 / i4"));
        assert!(format_psn_prompt(&tsq_opts, Lang::Id).ends_with("Balas: #4 1-2 / d4 / i4"));

        // 6. TurnStopQuestion without options (yes/no)
        let mut tsq_yn = base.clone();
        tsq_yn.kind = DecisionKind::TurnStopQuestion;
        tsq_yn.options = None;
        assert!(format_psn_prompt(&tsq_yn, Lang::En).ends_with("Reply: y4 / n4 / d4 / i4"));
        assert!(format_psn_prompt(&tsq_yn, Lang::Id).ends_with("Balas: y4 / n4 / d4 / i4"));

        // 7. TurnStopInfo
        let mut info = base.clone();
        info.kind = DecisionKind::TurnStopInfo;
        info.blocking = false;
        assert!(format_psn_prompt(&info, Lang::En).ends_with("Info only (details on mobile)"));
        assert!(format_psn_prompt(&info, Lang::Id).ends_with("Info saja (rincian di HP)"));
    }

    #[test]
    fn chunker_handles_unbroken_multibyte_and_empty_detail() {
        assert!(chunk_psn_detail("   \n\t  ", 0, Lang::En).is_none());

        let unbroken = "🔥".repeat(500);
        let mut count = 0;
        while let Some(chunk) = chunk_psn_detail(&unbroken, count, Lang::Id) {
            assert!(chunk.chars().count() <= 240);
            count += 1;
            assert!(count < 20);
        }
        assert!(count >= 3);
    }
}
