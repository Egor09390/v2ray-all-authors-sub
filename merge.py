import base64
import concurrent.futures
import datetime
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request

# 0 = collect 100% of unique configs from every author
MAX_PER_AUTHOR = 0

# Direct config repositories (16 authors, including active mirrors/corrected paths)
DIRECT_REPOS = [
    ("igareck", "igareck/vpn-configs-for-russia"),
    ("FLAT447", "FLAT447/v2ray-lists"),
    ("nikita29a", "nikita29a/FreeProxyList"),
    ("kort0881", "kort0881/vpn-vless-configs-russia"),
    ("aneek0", "aneek0/goida-vpn-configs"),
    ("Au1rxx", "Au1rxx/free-vpn-subscriptions"),
    ("barry-far", "barry-far/V2ray-Config"),
    ("Epodonios", "vomw/Epodonios-v2ray-configs"),
    ("ALIILAPRO", "ALIILAPRO/v2rayNG-Config"),
    ("0xRadikal", "0xRadikal/Free-v2ray-Configs"),
    ("Alirewa", "Alirewa/V2ray-Configs"),
    ("10ium", "10ium/V2Hub3"),
    ("itsyebekhe", "itsyebekhe/PSG"),
    ("4n0nymou3", "4n0nymou3/multi-proxy-config-fetcher"),
    ("MatinGhanbari", "MatinGhanbari/v2ray-configs"),
    ("MahsaFreeConfig", "mahsanet/MahsaFreeConfig"),
]

# Meta-aggregator whose README.md lists external raw subscription URLs
README_LINK_REPOS = [
    ("mehdirzfx", "mehdirzfx/v2ray-sub"),
]

PROTOCOLS = (
    "vless://",
    "vmess://",
    "trojan://",
    "ss://",
    "ssr://",
    "hy2://",
    "hysteria2://",
    "hysteria://",
    "tuic://",
    "wireguard://",
    "warp://",
)

SKIP_EXTS = {
    ".py", ".php", ".js", ".ts", ".tsx", ".mjs", ".go", ".java", ".c", ".cpp",
    ".sh", ".bat", ".ps1", ".yml", ".yaml", ".json", ".jsonc", ".toml", ".xml",
    ".html", ".css", ".md", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".webp", ".woff", ".woff2", ".ttf", ".pdf", ".zip", ".7z", ".gz", ".tar",
    ".exe", ".apk", ".dat", ".mmdb", ".lock", ".csv", ".log", ".ini", ".cfg",
    ".env", ".example", ".gitignore", ".gitattributes",
}

SKIP_DIR_PARTS = {
    ".github", ".git", "qr-codes", "qrcode", "tor-bridges", "assets",
    "images", "docs", "scripts", "src", "node_modules", "sub-checker",
}

SKIP_FILENAMES = {
    "license", "readme", "dockerfile", "makefile", "requirements.txt",
    "cname", "codeowners", "funding", "contributing", "code_of_conduct",
    "security", "agents",
}

GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")
URL_RE = re.compile(
    r"https://(?:raw\.githubusercontent\.com|cdn\.jsdelivr\.net/gh|gist\.githubusercontent\.com)/[^\s\"'<>`)\]]+"
)


def http_get(url: str, is_api: bool = False, timeout: int = 12) -> bytes | None:
    headers = {"User-Agent": "v2ray-all-authors-merger/1.0"}
    if is_api and GITHUB_TOKEN:
        headers["Authorization"] = f"Bearer {GITHUB_TOKEN}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read()
    except Exception:
        return None


def should_fetch(path: str, size: int) -> bool:
    if size <= 0 or size > 15_000_000:
        return False
    lower = path.lower()
    parts = lower.split("/")
    if any(p in SKIP_DIR_PARTS for p in parts[:-1]):
        return False
    name = parts[-1]
    if name in SKIP_FILENAMES or name.startswith("."):
        return False
    _, ext = os.path.splitext(name)
    if ext in SKIP_EXTS:
        return False
    return True


def try_decode_base64(text: str) -> str | None:
    cleaned = "".join(text.strip().split())
    if len(cleaned) < 16 or len(cleaned) > 25_000_000:
        return None
    pad = "=" * (-len(cleaned) % 4)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            decoded = decoder(cleaned + pad).decode("utf-8", errors="ignore")
            if any(p in decoded for p in PROTOCOLS):
                return decoded
        except Exception:
            continue
    return None


def extract_configs(raw_bytes: bytes) -> list[str]:
    if not raw_bytes:
        return []
    text = raw_bytes.decode("utf-8", errors="ignore")
    if not any(p in text for p in PROTOCOLS):
        decoded = try_decode_base64(text)
        if not decoded:
            return []
        text = decoded

    found = []
    for line in text.splitlines():
        line = line.strip()
        if not line or len(line) < 12 or " " in line:
            continue
        if line.startswith(PROTOCOLS):
            found.append(line)
    return found


def normalize_and_tag(config: str, author: str) -> tuple[str, str]:
    """Returns (dedup_key, tagged_config)."""
    if config.startswith("vmess://"):
        b64_part = config[8:].strip()
        try:
            pad = "=" * (-len(b64_part) % 4)
            data = json.loads(base64.b64decode(b64_part + pad).decode("utf-8"))
            if isinstance(data, dict):
                dedup_key = (
                    f"vmess|{data.get('add')}|{data.get('port')}|{data.get('id')}|"
                    f"{data.get('net')}|{data.get('type')}|{data.get('path')}|"
                    f"{data.get('sni')}|{data.get('host')}|{data.get('tls')}"
                )
                old_ps = str(data.get("ps", "")).strip()
                data["ps"] = f"[{author}] {old_ps}".strip()
                encoded = base64.b64encode(
                    json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                ).decode("ascii")
                return dedup_key, f"vmess://{encoded}"
        except Exception:
            return config, config

    if "#" in config:
        core, remark = config.split("#", 1)
        tagged_remark = f"{urllib.parse.quote(f'[{author}] ')}{remark}"
        return core, f"{core}#{tagged_remark}"
    return config, f"{config}#{urllib.parse.quote(f'[{author}]')}"


def process_direct_repo(author: str, repo: str) -> tuple[str, str, int, list[str]]:
    meta_raw = http_get(f"https://api.github.com/repos/{repo}", is_api=True)
    if not meta_raw:
        print(f"[SKIP] {repo}: failed to fetch repo metadata")
        return author, repo, 0, []

    branch = json.loads(meta_raw).get("default_branch", "main")
    tree_raw = http_get(
        f"https://api.github.com/repos/{repo}/git/trees/{branch}?recursive=1",
        is_api=True,
    )
    if not tree_raw:
        print(f"[SKIP] {repo}: failed to fetch tree")
        return author, repo, 0, []

    tree = json.loads(tree_raw).get("tree", [])
    urls = [
        f"https://raw.githubusercontent.com/{repo}/{branch}/{urllib.parse.quote(item['path'])}"
        for item in tree
        if item.get("type") == "blob" and should_fetch(item["path"], item.get("size", 0))
    ]

    configs: list[str] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=25) as pool:
        for raw_bytes in pool.map(http_get, urls):
            if raw_bytes:
                configs.extend(extract_configs(raw_bytes))

    print(f"[OK] {author} ({repo}): files={len(urls)}, raw_configs={len(configs)}")
    return author, repo, len(urls), configs


def process_readme_links_repo(author: str, repo: str) -> tuple[str, str, int, list[str]]:
    meta_raw = http_get(f"https://api.github.com/repos/{repo}", is_api=True)
    if not meta_raw:
        print(f"[SKIP] {repo}: failed to fetch repo metadata")
        return author, repo, 0, []

    branch = json.loads(meta_raw).get("default_branch", "main")
    readme_raw = http_get(f"https://raw.githubusercontent.com/{repo}/{branch}/README.md", timeout=20)
    if not readme_raw:
        print(f"[SKIP] {repo}: failed to fetch README.md")
        return author, repo, 0, []

    readme_text = readme_raw.decode("utf-8", errors="ignore")
    urls = sorted(set(URL_RE.findall(readme_text)))
    # Filter out obvious non-config assets
    sub_urls = [
        u for u in urls
        if not any(u.lower().endswith(ext) for ext in (".png", ".jpg", ".svg", ".md", ".yaml", ".yml", ".json", ".html"))
    ]

    configs: list[str] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=30) as pool:
        for raw_bytes in pool.map(http_get, sub_urls):
            if raw_bytes:
                configs.extend(extract_configs(raw_bytes))

    print(f"[OK] {author} ({repo}): linked_subs={len(sub_urls)}, raw_configs={len(configs)}")
    return author, repo, len(sub_urls), configs


def main():
    seen_global: set[str] = set()
    final_configs: list[str] = []
    stats: list[tuple[str, str, int, int, int]] = []

    all_tasks = [(process_direct_repo, a, r) for a, r in DIRECT_REPOS] + [
        (process_readme_links_repo, a, r) for a, r in README_LINK_REPOS
    ]

    for fn, author, repo in all_tasks:
        author, repo, src_count, raw_configs = fn(author, repo)
        added_for_author = 0
        for cfg in raw_configs:
            key, tagged = normalize_and_tag(cfg, author)
            if key in seen_global:
                continue
            seen_global.add(key)
            final_configs.append(tagged)
            added_for_author += 1
            if MAX_PER_AUTHOR > 0 and added_for_author >= MAX_PER_AUTHOR:
                break
        stats.append((author, repo, src_count, len(raw_configs), added_for_author))
        print(f"    -> unique added for {author}: {added_for_author}")

    # Write plain-text unified subscription (native v2rayNG format)
    # Guard against GitHub's 100 MB single-file hard limit (~90 MB safe cap)
    max_bytes = 90 * 1024 * 1024
    written_configs: list[str] = []
    current_bytes = 0
    for cfg in final_configs:
        line_bytes = len(cfg.encode("utf-8")) + 1
        if current_bytes + line_bytes > max_bytes:
            break
        written_configs.append(cfg)
        current_bytes += line_bytes

    plain_output = "\n".join(written_configs) + "\n"
    with open("all_configs.txt", "w", encoding="utf-8") as f:
        f.write(plain_output)

    # Also write base64 version if within safe GitHub file size (< 70 MB encoded)
    if len(plain_output.encode("utf-8")) < 50 * 1024 * 1024:
        b64_output = base64.b64encode(plain_output.encode("utf-8")).decode("ascii")
        with open("all_configs_base64.txt", "w", encoding="utf-8") as f:
            f.write(b64_output)
    elif os.path.exists("all_configs_base64.txt"):
        os.remove("all_configs_base64.txt")

    now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "# Unified v2rayNG Subscription (All 17 Authors)",
        "",
        f"Last updated: **{now_utc}**",
        f"Total unique configs: **{len(written_configs):,}** ({current_bytes / (1024 * 1024):.2f} MB)",
        "",
        "## Subscription URL (v2rayNG)",
        "",
        "- **Raw GitHub:** `https://raw.githubusercontent.com/Egor09390/v2ray-all-authors-sub/main/all_configs.txt`",
        "- **jsDelivr CDN:** `https://cdn.jsdelivr.net/gh/Egor09390/v2ray-all-authors-sub@main/all_configs.txt`",
        "",
        "## Breakdown by Author",
        "",
        "| # | Author | Source Repo | Files/Subs Scanned | Raw Configs | Unique Added |",
        "|---|---|---|---:|---:|---:|",
    ]
    for idx, (author, repo, src_count, raw_cnt, uniq_cnt) in enumerate(stats, 1):
        lines.append(
            f"| {idx} | {author} | `{repo}` | {src_count:,} | {raw_cnt:,} | {uniq_cnt:,} |"
        )
    lines.append("")

    with open("README.md", "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

    print(f"\nDONE: {len(written_configs):,} unique configs ({current_bytes / (1024 * 1024):.2f} MB)")


if __name__ == "__main__":
    main()
