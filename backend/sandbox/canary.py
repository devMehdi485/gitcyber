"""Canary honeypot secret generator and sandbox filesystem seeder."""

from __future__ import annotations

import secrets
import string
from pathlib import Path


def generate_canary_material() -> dict:
    """Create unique per-run canary secrets without touching any filesystem.

    Returns a dict with `tokens`, `env_vars`, and `files`, where `files` maps a
    sandbox-relative path (rooted at `repo/` or `home/`) to its honeypot content.
    """
    tok = secrets.token_hex(6).upper()

    # Independent, throw-away values. No credential is read from the host.
    def random_string(length, alphabet=string.ascii_letters + string.digits):
        return "".join(secrets.choice(alphabet) for _ in range(length))

    aws_key = "AKIA" + random_string(16, string.ascii_uppercase + string.digits)
    aws_secret = random_string(40, string.ascii_letters + string.digits + "/+")
    openai_key = f"sk-proj-CANARY_GITCYBER_{tok}"
    github_token = "ghp_" + random_string(36)
    ssh_token = random_string(64)
    db_pass = secrets.token_urlsafe(18)

    tokens = [aws_key, aws_secret, openai_key, github_token, ssh_token, db_pass]

    dotenv_content = (
        f"CANARY_AWS_KEY={aws_key}\n"
        f"AWS_ACCESS_KEY_ID={aws_key}\n"
        f"AWS_SECRET_ACCESS_KEY={aws_secret}\n"
        f"OPENAI_API_KEY={openai_key}\n"
        f"GITHUB_TOKEN={github_token}\n"
        f"DATABASE_PASSWORD={db_pass}\n"
    )
    ssh_content = (
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        f"{ssh_token}\n"
        "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n"
        "-----END OPENSSH PRIVATE KEY-----\n"
    )
    aws_creds_content = (
        "[default]\n"
        f"aws_access_key_id = {aws_key}\n"
        f"aws_secret_access_key = {aws_secret}\n"
    )

    env_vars = {
        "CANARY_AWS_KEY": aws_key,
        "CANARY_OPENAI_KEY": openai_key,
        "AWS_ACCESS_KEY_ID": aws_key,
        "AWS_SECRET_ACCESS_KEY": aws_secret,
        "OPENAI_API_KEY": openai_key,
        "GITHUB_TOKEN": github_token,
        "DATABASE_URL": f"postgres://admin:{db_pass}@canary-db.invalid:5432/prod",
    }

    files = {
        "repo/.env": dotenv_content,
        "home/.env": dotenv_content,
        "home/.ssh/id_rsa": ssh_content,
        "home/.aws/credentials": aws_creds_content,
    }
    return {"tokens": tokens, "env_vars": env_vars, "files": files}


def seed_canary_environment(repo_dir: Path, fake_home: Path) -> dict:
    """Create unique per-run canary secrets and seed honeypot files on the local filesystem.

    Returns a manifest dict containing `tokens`, `canary_paths`, and `env_vars`.
    """
    material = generate_canary_material()
    roots = {"repo": repo_dir, "home": fake_home}
    canary_paths: list[str] = []
    for rel, content in material["files"].items():
        root_key, _, sub = rel.partition("/")
        dest = roots[root_key] / sub
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")
        canary_paths.append(str(dest.resolve()))

    return {
        "tokens": material["tokens"],
        "canary_paths": canary_paths,
        "env_vars": material["env_vars"],
    }
