#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Generate or update the OmniVault Homebrew Formula manifest for CRACKRAMMER/homebrew-tap."""
from __future__ import annotations

import argparse
from pathlib import Path
import re

DEFAULT_REPO = 'CRACKRAMMER/OmniVault'
SHA256_RE = re.compile(r'^[0-9a-f]{64}$')


def normalize_version(raw: str) -> str:
    cleaned = raw.strip().lstrip('vV')
    if not re.fullmatch(r'[0-9A-Za-z._+-]+', cleaned):
        raise ValueError(f'Invalid release version: {raw!r}')
    return cleaned


def parse_checksums_file(path: Path) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for line in path.read_text(encoding='utf-8').splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith('#'):
            continue
        parts = stripped.split(None, 1)
        if len(parts) != 2:
            continue
        digest = parts[0].strip().lower()
        name = parts[1].strip().lstrip('*')
        if SHA256_RE.fullmatch(digest):
            mapping[Path(name).name] = digest
    return mapping


def render_formula(
    *,
    version: str,
    macos_arm64_sha: str | None = None,
    linux_x64_sha: str | None = None,
    linux_arm64_sha: str | None = None,
    repo: str = DEFAULT_REPO,
) -> str:
    ver = normalize_version(version)
    for label, digest in (
        ('macos-aarch64', macos_arm64_sha),
        ('linux-x86_64-musl', linux_x64_sha),
        ('linux-aarch64-musl', linux_arm64_sha),
    ):
        if digest and not SHA256_RE.fullmatch(digest.strip().lower()):
            raise ValueError(f'Invalid SHA-256 for {label}: {digest!r}')

    if not any((macos_arm64_sha, linux_x64_sha, linux_arm64_sha)):
        raise ValueError('At least one prebuilt OmniVault release archive SHA-256 is required')

    blocks: list[str] = []
    if macos_arm64_sha:
        blocks.append(
            f'''  on_macos do
    on_arm do
      url "https://github.com/{repo}/releases/download/v#{{version}}/omnivault-v#{{version}}-macos-aarch64.tar.gz"
      sha256 "{macos_arm64_sha.lower()}"
    end
  end'''
        )

    linux_parts: list[str] = []
    if linux_x64_sha:
        linux_parts.append(
            f'''    on_intel do
      url "https://github.com/{repo}/releases/download/v#{{version}}/omnivault-v#{{version}}-linux-x86_64-musl.tar.gz"
      sha256 "{linux_x64_sha.lower()}"
    end'''
        )
    if linux_arm64_sha:
        linux_parts.append(
            f'''    on_arm do
      url "https://github.com/{repo}/releases/download/v#{{version}}/omnivault-v#{{version}}-linux-aarch64-musl.tar.gz"
      sha256 "{linux_arm64_sha.lower()}"
    end'''
        )
    if linux_parts:
        blocks.append('  on_linux do\n' + '\n'.join(linux_parts) + '\n  end')

    platform_blocks = '\n\n'.join(blocks)

    return f'''class Omnivault < Formula
  desc "Self-hosted multi-library OBLP v1 book server with R2/S3 storage pools and Admin Console"
  homepage "https://github.com/{repo}"
  version "{ver}"
  license "MIT"

{platform_blocks}

  def install
    bin.install "omni-vault"
    pkgshare.install "admin" if File.directory?("admin")
    pkgshare.install "admin-library" if File.directory?("admin-library")
    pkgshare.install "restore.py" if File.exist?("restore.py")
    pkgshare.install "deploy" if File.directory?("deploy")
  end

  def post_install
    (var/"omnivault/books").mkpath
  end

  service do
    run [
      opt_bin/"omni-vault",
      "--host", "127.0.0.1",
      "--port", "1430",
      "--storage", var/"omnivault/books",
      "--admin-dir", opt_pkgshare/"admin"
    ]
    keep_alive true
    working_dir var/"omnivault"
    log_path var/"log/omnivault.log"
    error_log_path var/"log/omnivault.log"
  end

  def caveats
    <<~EOS
      Admin Console static assets are installed under:
        #{{opt_pkgshare}}/admin

      Quick start (Solo mode):
        OMNI_ADMIN_TOKEN="$(openssl rand -base64 32)" \\
        OMNI_STORAGE_MASTER_KEY="$(openssl rand -hex 32)" \\
        omni-vault --host 127.0.0.1 --port 1430 \\
          --storage #{{var}}/omnivault/books \\
          --admin-dir #{{opt_pkgshare}}/admin
    EOS
  end

  test do
    assert_match version.to_s, shell_output("#{{bin}}/omni-vault --version")
  end
end
'''


def update_tap_formula(
    *,
    tap_dir: Path,
    version: str,
    macos_arm64_sha: str | None,
    linux_x64_sha: str | None,
    linux_arm64_sha: str | None,
    repo: str = DEFAULT_REPO,
) -> Path:
    formula_dir = tap_dir / 'Formula'
    formula_dir.mkdir(parents=True, exist_ok=True)
    formula_path = formula_dir / 'omnivault.rb'
    formula_path.write_text(
        render_formula(
            version=version,
            macos_arm64_sha=macos_arm64_sha,
            linux_x64_sha=linux_x64_sha,
            linux_arm64_sha=linux_arm64_sha,
            repo=repo,
        ),
        encoding='utf-8',
    )
    return formula_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tap-dir', type=Path, required=True, help='Root directory of homebrew-tap checkout')
    parser.add_argument('--version', required=True, help='Release version (e.g. 1.5.0 or v1.5.0)')
    parser.add_argument('--repo', default=DEFAULT_REPO, help='GitHub owner/repo hosting release archives')
    parser.add_argument('--checksums', type=Path, required=True, help='Path to SHA256SUMS.txt')
    args = parser.parse_args(argv)

    ver = normalize_version(args.version)
    sums = parse_checksums_file(args.checksums)
    macos_arm64 = sums.get(f'omnivault-v{ver}-macos-aarch64.tar.gz')
    linux_x64 = sums.get(f'omnivault-v{ver}-linux-x86_64-musl.tar.gz')
    linux_arm64 = sums.get(f'omnivault-v{ver}-linux-aarch64-musl.tar.gz')
    if not any((macos_arm64, linux_x64, linux_arm64)):
        raise SystemExit(f'No matching omnivault-v{ver}-*.tar.gz entries in {args.checksums}')

    written = update_tap_formula(
        tap_dir=args.tap_dir,
        version=ver,
        macos_arm64_sha=macos_arm64,
        linux_x64_sha=linux_x64,
        linux_arm64_sha=linux_arm64,
        repo=args.repo,
    )
    print(written)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
