# Authentication -- Setup & Testing

This is the operational companion to `docs/IAM_AND_RBAC.md` (the binding
contract for role/permission names, API shapes, and audit semantics).
This doc covers: what to configure, how to exercise every flow manually,
and what's genuinely still open.

## Configuration

Everything below has a safe, zero-secret default -- a fresh checkout with
no `.env` changes works immediately in `offline`/`console` mode. See
`configuration/.env.example` for the full list with inline comments.

| Setting | Default | Notes |
|---|---|---|
| `AI_PROVIDER` | `offline` | Unrelated to auth -- listed here only because it's the sibling pattern this section's defaults follow. |
| `PASSWORD_MIN_LENGTH` / `MAX_LENGTH` | 12 / 128 | Floor is above the feature spec's stated 8, to match the pre-existing admin-create-user field rather than loosen it. |
| `REGISTRATION_ENABLED` | `true` | Set `false` to require every account be admin-provisioned via `POST /users`. |
| `ACCOUNT_LOCKOUT_THRESHOLD` | 5 | Consecutive failed logins before lockout. |
| `ACCOUNT_LOCKOUT_BASE_SECONDS` / `MAX_SECONDS` | 60 / 3600 | Progressive backoff -- doubles per failure past the threshold, capped. |
| `PASSWORD_RESET_TOKEN_TTL_MINUTES` | 30 | |
| `EMAIL_VERIFICATION_TOKEN_TTL_MINUTES` | 1440 (24h) | |
| `PASSWORD_HISTORY_SIZE` | 5 | Last N password hashes checked to block reuse. |
| `REMEMBER_ME_FALSE_REFRESH_TOKEN_HOURS` | 12 | Session-lifetime cookie's server-side backing token duration. |
| `EMAIL_PROVIDER` | `console` | `console` logs instead of sending (no secret needed); `smtp` requires `SMTP_HOST` at minimum. |
| `FRONTEND_BASE_URL` | `http://localhost:5173` | Used only to build links embedded in emails. |

## Manual testing checklist

Every item below was exercised end-to-end against a real Postgres
instance during this pass (not just read/reasoned about) -- this
checklist is that same script, so anyone can repeat it.

1. **Registration** -- `POST /auth/register` with a new username/email
   → 201, `role: "standard_user"`. Repeat with the same username →
   409. Weak password → 422 with `error.code: WEAK_PASSWORD`.
   Mismatched `confirm_password` → 422.
2. **Login** -- by username, then by email, same credentials → both 200.
   Wrong password → 401, generic message (doesn't reveal which was wrong).
3. **Account lockout** -- `ACCOUNT_LOCKOUT_THRESHOLD` wrong-password
   attempts against one account, then the *correct* password → still
   401, `error.code: ACCOUNT_LOCKED`. Wait out `ACCOUNT_LOCKOUT_BASE_SECONDS`
   (or reset via a successful password reset, see #5) → succeeds again.
4. **Change password** -- wrong `current_password` → 401. New password
   same as current → 422 `PASSWORD_REUSE`. Valid change → 204, and the
   refresh-token cookie issued *before* the change no longer works on
   `POST /auth/refresh` (401) -- every other session was revoked.
5. **Forgot / reset password** -- `POST /auth/forgot-password` with a
   real identifier and a fake one → both 200, identical body. The
   console email provider logs the raw reset link (search app logs for
   `email_dispatched_console`) -- use that token against
   `POST /auth/reset-password`: garbage token → 401; real token → 204;
   reusing the same token again → 401 (single-use). Also clears any
   lockout from #3.
6. **Sessions** -- log in, `GET /auth/sessions` → one entry,
   `is_current: true`. Log in again from a different "device" (a fresh
   client/cookie jar) → two entries, only the second flagged current.
   `DELETE /auth/sessions/{id}` on the *other* one → it disappears.
   `POST /auth/sessions/logout-all` → list is empty afterward.
7. **Profile & email verification** -- `PATCH /auth/profile` with a new
   `full_name` → applies immediately. With a new `email` → response's
   `email` is unchanged, `pending_email` is the new value; the console
   provider logs a verification link; `POST /auth/verify-email?token=...`
   with that token → `email` updates, `pending_email` clears.
8. **Password policy** -- `GET /auth/password-policy` → `min_length`/
   `max_length` match `Settings.PASSWORD_MIN_LENGTH`/`MAX_LENGTH`.

## Known limitations

See `docs/IAM_AND_RBAC.md` §6 ("Known gaps") for the full, current list --
kept in one place rather than duplicated here. Headlines: rate limiters
and the AI response cache are in-process only (no shared store, fine for
this single-process deployment); the common-weak-password check is a
small hand-picked list, not a breached-password corpus; and
`get_settings()`'s process-wide `@lru_cache` means a few internal
service-layer calls don't honor per-test `Settings` overrides the way
route-level `Depends(get_settings)` parameters do (worked around with
`monkeypatch` where it mattered for testing -- see
`tests/integration/test_auth.py`'s `TestAccountLockout`).
