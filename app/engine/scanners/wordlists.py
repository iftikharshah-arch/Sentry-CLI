"""
Conservative wordlists for directory_scanner and sensitive_file_scanner.

Deliberately small -- ThreatModel.md's DoS mitigation for
directory_scanner is "low concurrency + delay" as a binding NFR, and a
short, high-signal list keeps a full scan reasonably fast even at low
concurrency. A larger configurable wordlist is a reasonable future
enhancement, not built here since no such requirement was specified.
"""

COMMON_DIRECTORIES = [
    "admin", "administrator", "login", "wp-admin", "wp-login.php",
    "api", "api/v1", "backup", "backups", "config", "console",
    "dashboard", "debug", "docs", "phpmyadmin", "server-status",
    "swagger", "swagger-ui", "test", "tmp", "upload", "uploads",
]

SENSITIVE_FILES = [
    # .env exposure (ADR/task: ".env Exposure") -- common variants beyond
    # the bare filename, since many deployments rename per-environment.
    ".env", ".env.local", ".env.production", ".env.development", ".env.staging",
    ".env.bak", ".env.save", ".env.example",
    # Git exposure (task: "Git Exposure") -- a readable .git/ directory lets
    # an attacker reconstruct full source history, not just current files.
    # Gatekeeper Phase 3 (HANDOFF_claude5_recon_fingerprinting.md section 2):
    # ".git/COMMIT_EDITMSG" removed from this list. sensitive_file_scanner.py's
    # _validate_content had no validator for it (nor for arbitrary free-text
    # commit messages generally -- there's no reliable structural signature
    # to check, unlike the binary/structured files below), so every probe of
    # it could only ever end in "content_unverified" no matter what the
    # target returned: a wordlist entry that spent a request per scan but
    # could never become a confirmed finding. Kept in the same spirit as the
    # existing .gitignore/.bak/.old scope-out below rather than adding a
    # validator with no real way to authenticate it.
    ".git/config", ".git/HEAD", ".git/index", ".git/logs/HEAD", ".gitignore",
    # Other VCS/config exposure, same "readable metadata leaks a lot" shape.
    ".svn/entries", ".hg/hgrc",
    ".htaccess", ".htpasswd", "web.config", "wp-config.php.bak",
    "config.php.bak", "id_rsa", "id_rsa.pub", "docker-compose.yml",
    "docker-compose.yml.bak", ".aws/credentials", ".ssh/id_rsa",
    "backup.sql", "database.sql", ".DS_Store",
    # Backup files (task: "Backup Files") -- editors/deploy scripts commonly
    # leave one of these next to the real file; kept generic (not tied to
    # a specific app filename) since we don't know the target's stack yet.
    "backup.zip", "backup.tar.gz", "backup.tar", "site.zip", "www.zip",
    "index.php.bak", "index.html.bak", "index.php.old", "index.html~",
    "config.bak", "config.old", "settings.py.bak", ".env~",
]

# Common unauthenticated API documentation / spec endpoints (task: "API
# Security Checks"). An exposed machine-readable spec isn't a vulnerability
# by itself, but it's a reconnaissance aid an attacker shouldn't get for
# free, and it's frequently left enabled by accident in production --
# api_security_scanner reports presence as an info/low finding, not
# "exploited."
API_DOC_PATHS = [
    "swagger.json", "swagger.yaml", "openapi.json", "openapi.yaml",
    "api/swagger.json", "api-docs", "v2/api-docs", "v3/api-docs",
    "graphql", "api/graphql",
]
