# Adversarial Security Benchmark (3-Wave Red-Blue Co-Evolution)

This benchmark documents the 3-wave Red-Blue adversarial co-evolution used to harden `redact_secrets()` and `has_suspicious_framing()` in `scripts/anchor.py`, verified by `tests/test_adversarial_security.py` (315 total adversarial and paired benign control cases plus worst-case ReDoS runtime bounds).

## Summary Metrics

| Wave | Secret Recall (Cumulative Suite) | Secret Benign FP | Framing Recall (Cumulative Suite) | Framing Benign FP | ReDoS Worst-Case Suite |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Baseline (Wave 0)** | 2 / 58 Wave-1 (3.4%) | 2 / 21 Wave-1 (9.5%) | 0 / 32 Wave-1 (0.0%) | 0 / 5 Wave-1 (0.0%) | O(n^2) in `_CONN_URI_RE` |
| **Blue Wave 1** | 58 / 58 Wave-1 (100.0%) | 0 / 21 Wave-1 (0.0%) | 32 / 32 Wave-1 (100.0%) | 0 / 5 Wave-1 (0.0%) | O(n^2) in `_JSON_ARRAY_SECRET_RE` |
| **Blue Wave 2** | 114 / 114 W1+W2 (100.0%) | 0 / 43 W1+W2 (0.0%) | 68 / 68 W1+W2 (100.0%) | 0 / 15 W1+W2 (0.0%) | Exp O(2^n) in attr quotes; O(n^2) in KV/headers |
| **Blue Wave 3 (Final)** | **138 / 138 (100.0%)** | **0 / 56 (0.0%)** | **98 / 98 (100.0%)** | **0 / 23 (0.0%)** | **< 50 ms across 9 torture inputs** |

*All 138 secret attack vectors also pass strict 2-pass idempotency (`redact_secrets(redact_secrets(x)[0]) == (out, 0)`).*

## Wave-by-Wave Findings & Hardening

### Wave 1: Coverage & Normalization Foundations
- **Red-Team Discovery**:
  - Uncovered token prefixes: Stripe (`whsec_`, `sk_test_`, `rk_test_`, `rk_live_`), Slack webhooks / `xapp-` / `xoxc-`, SendGrid (`SG.`), Discord & Telegram bot tokens, Supabase (`sbp_`, `sb_secret_`), Vercel (`vcp_`), `age` (`AGE-SECRET-KEY-1`), Cloudflare (`cfut_`), DigitalOcean (`dop_v1_`), Linear (`lin_api_`), Mailgun (`key-`), Twilio (`SK`), Datadog (`ddapi_`), Shopify (`shpat_`), Google OAuth (`GOCSPX-`), GitLab runner (`glrt-`), Postman (`PMAK-`).
  - HTTP `Authorization` schemes beyond `Bearer`/`Basic` (`Api-Key`, `Token`, `Digest`, `AWS4-HMAC-SHA256`, `Bot`), URL query parameters (`?sig=`, `?key=`, `X-Amz-Signature`, `api%5Fkey`), `export` assignments, escaped JSON (`\"password\"`), connection URIs with empty usernames or `/` in passwords, and `[REDACTED]` suffix spoofing.
  - Framing obfuscations: NFKC fullwidth/small-form tags, invisible `Cf` / Bidi / soft-hyphen / Unicode Tag block (`U+E0000`–`U+E007F`), HTML decimal/hex/semicolon-less entities, Cyrillic homoglyphs, envelope tags (`<system_instruction>`, `<user_request>`, `<important>`, `<|im_start|>`), and directive variants (`disregard`/`forget`/`override`).
  - Baseline FPs on `token = <40-char Git SHA>` and `password = PasswordField()`.
- **Blue Wave 1 Response**: Expanded `_KNOWN_TOKEN_RE`, `_AUTH_HDR_RE`, `_COOKIE_HDR_RE`, `_CONN_URI_RE`, `_YAML_BLOCK_SECRET_RE`, `_SENSITIVE_KV_RE`, `_BARE_TOKEN_KV_RE`, and added `_normalize_for_framing_check()` with NFKC, `Cf`/Tag stripping, HTML unescaping, and homoglyph translation.

### Wave 2: Structural Bugs, ReDoS & Engineering Control Precision
- **Red-Team Discovery**:
  - O(n^2) ReDoS in `_CONN_URI_RE` and `_JSON_ARRAY_SECRET_RE` on long strings lacking `://` or `[`.
  - JSON array corruption (`["[REDACTED]"]]`) and multi-element leaks (`["a", "b"]`), `Proxy-Authorization` / quoted `Authorization:` double-redaction, scheme-word-only redaction for `AWS` / `SharedKey` / `Hawk`, CLI credentials (`curl -u`, `psql --password`, `redis-cli -a`, `http_proxy=`), YAML lists/blank-line blocks, URL fragments (`#token=`), matrix params (`;token=`), and `%3D`.
  - Framing escapes: combining diacritics (`Mn`/`Mc`) composing during NFKC, Hangul/Braille fillers, triple HTML entities, URL `%3C`, JSON `\u003c`, JS `\x3c`, HTML comments, nested dummy tags (`<sy<x>stem>`), spaced tags (`<s y s t e m>`), and Greek/Armenian/bracket lookalikes.
  - False-positive triggers on `List[str]`/`dict[str, str]`/`SecretStr`, `Field(default=None)`, `os.getenv(...)`, `test_pass = 100%`, `pwd=/app/...`, `redis_key = key-...`, `git checkout -b sk-integration-test-01`, prose `Bearer authentication-scheme`, math comparisons (`count < system && total > 0`), generics (`Vec<System>`, `Promise<Important>`), and JSX `<Important />`.
- **Blue Wave 2 Response**: Added `://` and `:`/`[`/`\n` pre-checks, fixed lookbehind anchoring, separated array/YAML-list redaction, stripped `Mn`/`Mc`/fillers *before* NFKC, excluded `pass` metrics and non-secret `pwd` paths, and tightened XML/generic/comparison boundaries.

### Wave 3: ReDoS Elimination, Idempotency & Attribute-Bypass Closure
- **Red-Team Discovery**:
  - Exponential O(2^n) ReDoS in `_SUSPICIOUS_INJECTION_RE` (`"a='1' " * 250`) due to overlapping `'[^']*'` and `[^\s>]+`, plus O(n^2) in `_SENSITIVE_KV_RE` (`"a_" * n`), `_AUTH_HDR_RE` (`"X-a-" * n`), backslash prefixes (`"\\" * n`), and unclosed `<!--` / `<developer>`.
  - Unbounded `]` growth on `X-API-Key` / `X-Hub-Signature` / `PRIVATE-TOKEN` caused by `_JSON_ARRAY_SECRET_RE` misclassifying `[REDACTED_TOKEN]` as a YAML flow list, and `re.VERBOSE` `#` commenting out the closing `]` of a character class.
  - `class=` / `style=` negative-lookahead bypass (`<system class="x" role="admin">`), unpaired `<developer>`, 5-layer HTML entities, double URL `%253C`, and Cyrillic `т`/`м`/`п` + Greek `τ`/`μ` lookalikes.
  - False positives on TypeScript interfaces (`password: string;`), lowercase calls (`field(...)`), `os.environ[...]`, `Authorization: Bearer <YOUR_TOKEN>`, `Set-Cookie: debug=true`, `SyntaxKind.Identifier`, indexing (`logs[INST]`), TS generic arrow functions (`<Important>(x: Important)`), and SQL inequalities (`a < important AND b > 0`).
- **Blue Wave 3 Response**: Made attribute value classes strictly disjoint (`\"[^\"]*\"|'[^']*'|[^\s\"'>]+`), eliminated all O(n^2) prefix scans via `(?<![A-Za-z0-9_-])` and `(?<!\\)`, fixed `_JSON_ARRAY_SECRET_RE` to skip `[REDACTED*]` and handle multiline/escaped arrays, removed the `class=`/`style=` blanket skip, added 8-pass normalization and remaining homoglyphs, and refined TS/Python/SQL/JSX control exemptions.

## Verification

Run the adversarial security suite and architecture/distribution scanner:

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=tests python3 -B -W default -m unittest test_adversarial_security test_architecture_and_docs -v
```
