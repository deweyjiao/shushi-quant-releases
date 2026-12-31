"""数士投研 GitHub Releases OTA 发布/签名共用纯函数（不依赖第三方库）。"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

EXPECTED_CERT_SHA256 = (
    "91024e3dfacf6306117945a0feeba88fe98835c33ba52f75ac6af25c8583532a"
)
LATEST_MANIFEST_URL = (
    "https://github.com/deweyjiao/shushi-quant-releases/releases/latest/download/ota-update.json"
)
RELEASE_REPO = "deweyjiao/shushi-quant-releases"
SIGNER_TAG_PREFIX = "ota-sign-"
META_ASSET_NAME = "ota-release-meta.json"
MANIFEST_ASSET_NAME = "ota-update.json"
APPLICATION_ID = "com.finance.finance_chart"
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

SUPPORTED_ABIS = ("arm64-v8a", "x86_64")
PATCH_FORMAT_HDIFF_WD = "hdiff-wd"
SUPPORTED_PATCH_FORMATS = (PATCH_FORMAT_HDIFF_WD,)
OUTPUT_ASSET_NAMES = {
    "arm64-v8a": "shushi-arm64-v8a.apk",
    "x86_64": "shushi-x86_64.apk",
}
INPUT_ASSET_NAMES = {
    "arm64-v8a": "unsigned-arm64-v8a.apk",
    "x86_64": "unsigned-x86_64.apk",
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def parse_badging(text: str) -> dict:
    m = re.search(
        r"package:\s*name='([^']+)'\s+versionCode='(\d+)'\s+versionName='([^']*)'",
        text,
    )
    if not m:
        raise ValueError(f"无法从 aapt badging 解析包信息: {text[:200]}")
    return {
        "packageName": m.group(1),
        "versionCode": int(m.group(2)),
        "versionName": m.group(3),
    }


def parse_signer_certs(text: str) -> set[str]:
    return {
        h.lower()
        for h in re.findall(r"certificate SHA-256 digest:\s*([0-9a-fA-F]{64})", text)
    }


def asset_download_url(repo: str, tag: str, asset_name: str) -> str:
    return (
        f"https://github.com/{repo}/releases/download/"
        f"{urllib.parse.quote(tag, safe='')}/"
        f"{urllib.parse.quote(asset_name, safe='')}"
    )


def patch_asset_name(abi: str, from_sha256: str, to_sha256: str) -> str:
    """差分包资产名：用新旧 APK 的 SHA-256 前缀唯一标识一对版本。"""
    from_sha = str(from_sha256).lower()
    to_sha = str(to_sha256).lower()
    if not SHA256_RE.match(from_sha) or not SHA256_RE.match(to_sha):
        raise ValueError("patch_asset_name 需要合法的 SHA-256")
    return f"patch-{abi}-{from_sha[:16]}-to-{to_sha[:16]}.hdiff"


def build_manifest(
    meta: dict,
    package_results: dict[str, dict],
    patch_results: dict[str, list[dict]] | None = None,
) -> dict:
    if not package_results:
        raise ValueError("至少要发布一个架构的安装包")
    release_tag = meta["releaseTag"]
    repo = meta["repo"]
    version_names = {p["versionName"] for p in package_results.values()}
    if len(version_names) != 1:
        raise ValueError(f"各架构 versionName 不一致: {sorted(version_names)}")

    primary_abi = "arm64-v8a" if "arm64-v8a" in package_results else sorted(package_results)[0]
    primary = package_results[primary_abi]
    packages: dict[str, dict] = {}
    for abi in sorted(package_results):
        p = package_results[abi]
        out_name = p["outputAsset"]
        packages[abi] = {
            "versionCode": int(p["versionCode"]),
            "versionName": p["versionName"],
            "urls": [asset_download_url(repo, release_tag, out_name)],
            "size": int(p["size"]),
            "sha256": p["sha256"].lower(),
        }
        patches = (patch_results or {}).get(abi) or []
        if patches:
            packages[abi]["patches"] = [dict(patch) for patch in patches]

    manifest = {
        "schema": 1,
        "tagName": release_tag,
        "versionCode": int(primary["versionCode"]),
        "versionName": primary["versionName"],
        "title": meta.get("title") or release_tag,
        "notes": meta.get("notes") or "",
        "mandatory": bool(meta.get("mandatory", False)),
        "publishedAt": int(meta.get("publishedAt") or int(time.time() * 1000)),
        "packages": packages,
    }
    validate_manifest(manifest)
    return manifest


def validate_manifest(manifest: dict) -> None:
    if manifest.get("schema") != 1:
        raise ValueError("清单 schema 必须为 1")
    if not str(manifest.get("versionName", "")).strip():
        raise ValueError("清单缺少 versionName")
    if int(manifest.get("versionCode", 0)) <= 0:
        raise ValueError("清单缺少有效 versionCode")
    packages = manifest.get("packages")
    if not isinstance(packages, dict) or not packages:
        raise ValueError("清单 packages 为空")
    for abi, pkg in packages.items():
        if not isinstance(pkg, dict):
            raise ValueError(f"packages.{abi} 格式错误")
        if int(pkg.get("versionCode", 0)) <= 0 or int(pkg.get("size", 0)) <= 0:
            raise ValueError(f"packages.{abi} 的 versionCode/size 无效")
        sha = str(pkg.get("sha256", "")).lower()
        if not SHA256_RE.match(sha):
            raise ValueError(f"packages.{abi} 的 sha256 无效")
        urls = pkg.get("urls")
        if not isinstance(urls, list) or not urls or not all(
            isinstance(u, str) and u.startswith("https://") for u in urls
        ):
            raise ValueError(f"packages.{abi} 缺少 HTTPS 下载地址")
        patches = pkg.get("patches")
        if patches is None:
            continue
        if not isinstance(patches, list):
            raise ValueError(f"packages.{abi}.patches 必须是数组")
        seen_from: set[str] = set()
        for patch in patches:
            if not isinstance(patch, dict):
                raise ValueError(f"packages.{abi}.patches 条目格式错误")
            from_sha = str(patch.get("fromSha256", "")).lower()
            to_sha = str(patch.get("toSha256", "")).lower()
            if not SHA256_RE.match(from_sha) or not SHA256_RE.match(to_sha):
                raise ValueError(f"packages.{abi}.patches 的 from/to SHA-256 无效")
            if from_sha == to_sha:
                raise ValueError(f"packages.{abi}.patches 的 from/to SHA-256 不能相同")
            if to_sha != sha:
                raise ValueError(f"packages.{abi}.patches 的 toSha256 必须等于 packages.{abi}.sha256")
            if from_sha in seen_from:
                raise ValueError(f"packages.{abi}.patches 存在重复 fromSha256")
            seen_from.add(from_sha)
            if patch.get("format") not in SUPPORTED_PATCH_FORMATS:
                raise ValueError(f"packages.{abi}.patches 的 format 不受支持")
            if int(patch.get("size", 0)) <= 0:
                raise ValueError(f"packages.{abi}.patches 的 size 无效")
            if not SHA256_RE.match(str(patch.get("sha256", "")).lower()):
                raise ValueError(f"packages.{abi}.patches 的 sha256 无效")
            patch_urls = patch.get("urls")
            if not isinstance(patch_urls, list) or not patch_urls or not all(
                isinstance(u, str) and u.startswith("https://") for u in patch_urls
            ):
                raise ValueError(f"packages.{abi}.patches 缺少 HTTPS 下载地址")
            if "fromVersionCode" in patch and int(patch["fromVersionCode"]) <= 0:
                raise ValueError(f"packages.{abi}.patches 的 fromVersionCode 无效")
            if "fromVersionName" in patch and not str(patch["fromVersionName"]).strip():
                raise ValueError(f"packages.{abi}.patches 的 fromVersionName 为空")


def manifest_to_json_bytes(manifest: dict) -> bytes:
    return (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


API_BASE = "https://api.github.com"
UPLOAD_BASE = "https://uploads.github.com"
API_VERSION = "2022-11-28"


class SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """跟随跨域跳转时剥离 Authorization，避免把 GitHub token 带给对象存储域名。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is None:
            return None
        old_netloc = urllib.parse.urlparse(req.full_url).netloc.lower()
        new_netloc = urllib.parse.urlparse(newurl).netloc.lower()
        if old_netloc != new_netloc:
            for key in list(new_req.headers) + list(new_req.unredirected_hdrs):
                if key.lower() == "authorization":
                    new_req.remove_header(key)
        return new_req


OPENER = urllib.request.build_opener(SafeRedirectHandler())
# 本机回环地址不走系统代理：Windows 上的系统代理（如 127.0.0.1:22307）会把
# 本地测试服务器的请求转给代理，代理不在线时表现为连接被关闭。
_LOCAL_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}), SafeRedirectHandler()
)


def _opener_for(url: str):
    host = (urllib.parse.urlparse(url).hostname or "").lower()
    if host in ("127.0.0.1", "localhost", "::1"):
        return _LOCAL_OPENER
    return OPENER


def api_request(
    method: str,
    path_or_url: str,
    token: str,
    body: dict | bytes | None = None,
    content_type: str = "application/json",
    timeout: int = 120,
    retries: int = 5,
    unauthenticated: bool = False,
):
    url = (
        path_or_url
        if path_or_url.startswith("http")
        else f"{API_BASE}{path_or_url}"
    )
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": API_VERSION,
        "User-Agent": "ShushiQuant-OtaPublisher",
    }
    if not unauthenticated:
        headers["Authorization"] = f"Bearer {token}"
    data: bytes | None = None
    if isinstance(body, bytes):
        data = body
        headers["Content-Type"] = content_type
    elif body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = content_type

    last_error: Exception | None = None
    for attempt in range(retries):
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with _opener_for(url).open(req, timeout=timeout) as resp:
                raw = resp.read()
                if raw_type_is_json(resp) or (raw and raw[:1] in (b"{", b"[")):
                    try:
                        return json.loads(raw.decode("utf-8"))
                    except (ValueError, UnicodeDecodeError):
                        return raw
                return raw
        except urllib.error.HTTPError as e:
            payload = b""
            try:
                payload = e.read()
            except Exception:
                pass
            last_error = e
            if e.code in (429, 502, 503, 504) and attempt < retries - 1:
                time.sleep(2 * (attempt + 1))
                continue
            detail = payload[:400].decode("utf-8", errors="replace")
            raise RuntimeError(f"GitHub API {method} {path_or_url} 返回 {e.code}: {detail}") from e
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            last_error = e
            if attempt < retries - 1:
                time.sleep(2 * (attempt + 1))
                continue
            raise RuntimeError(f"GitHub API {method} {path_or_url} 网络失败: {e}") from e
    raise RuntimeError(f"GitHub API 请求失败: {last_error}")


def raw_type_is_json(resp) -> bool:
    ctype = resp.headers.get("Content-Type", "") if resp.headers else ""
    return "json" in ctype.lower()


def list_release_assets(repo: str, release_id: int, token: str) -> list[dict]:
    assets: list[dict] = []
    page = 1
    while True:
        batch = api_request(
            "GET",
            f"/repos/{repo}/releases/{release_id}/assets?per_page=100&page={page}",
            token,
        )
        if not batch:
            break
        assets.extend(batch)
        if len(batch) < 100:
            break
        page += 1
    return assets


def delete_assets_by_name(repo: str, release_id: int, names: set[str], token: str) -> int:
    removed = 0
    for asset in list_release_assets(repo, release_id, token):
        if asset.get("name") in names:
            api_request(
                "DELETE",
                f"/repos/{repo}/releases/assets/{asset['id']}",
                token,
                retries=3,
            )
            removed += 1
    return removed


def download_asset_to_file(asset: dict, dest: str, token: str, retries: int = 6) -> None:
    expected_size = int(asset["size"])
    url = asset["url"]
    os.makedirs(os.path.dirname(os.path.abspath(dest)), exist_ok=True)
    for attempt in range(retries):
        tmp = f"{dest}.download-{os.getpid()}.part"
        try:
            headers = {
                "Accept": "application/octet-stream",
                "X-GitHub-Api-Version": API_VERSION,
                "Authorization": f"Bearer {token}",
                "User-Agent": "ShushiQuant-OtaPublisher",
            }
            req = urllib.request.Request(url, headers=headers, method="GET")
            with OPENER.open(req, timeout=120) as resp, open(tmp, "wb") as out:
                while True:
                    chunk = resp.read(1024 * 1024)
                    if not chunk:
                        break
                    out.write(chunk)
            actual = os.path.getsize(tmp)
            if actual != expected_size:
                raise IOError(f"下载字节数 {actual} 与 GitHub 记录 {expected_size} 不一致")
            os.replace(tmp, dest)
            return
        except Exception:
            if os.path.exists(tmp):
                try:
                    os.remove(tmp)
                except OSError:
                    pass
            if attempt == retries - 1:
                raise
            time.sleep(3 * (attempt + 1))


def upload_asset(
    repo: str,
    release_id: int,
    name: str,
    file_path: str,
    content_type: str,
    token: str,
    retries: int = 6,
) -> dict:
    expected_size = os.path.getsize(file_path)
    quoted_name = urllib.parse.quote(name, safe="")
    url = f"{UPLOAD_BASE}/repos/{repo}/releases/{release_id}/assets?name={quoted_name}"

    for attempt in range(retries):
        delete_assets_by_name(repo, release_id, {name}, token)
        cmd = [
            "curl",
            "-sS",
            "-L",
            "--connect-timeout",
            "30",
            "--max-time",
            "3600",
            "-w",
            "\n%{http_code}",
            "-K",
            "-",
            "-X",
            "POST",
            "-H",
            "Accept: application/vnd.github+json",
            "-H",
            f"Content-Type: {content_type}",
            "--data-binary",
            f"@{file_path}",
            url,
        ]
        # 通过 stdin 把 Authorization 传给 curl，避免 token 出现在本机进程命令行里。
        curl_config = f'header = "Authorization: Bearer {token}"\n'.encode("utf-8")
        proc = subprocess.run(
            cmd, input=curl_config, capture_output=True, timeout=3700
        )
        stdout = proc.stdout or b""
        status_text = stdout.rsplit(b"\n", 1)[-1].strip().decode("ascii", "replace")
        body_bytes = stdout.rsplit(b"\n", 1)[0] if b"\n" in stdout else b""
        ok_http = status_text in ("200", "201")
        parsed: dict = {}
        if ok_http and body_bytes:
            try:
                parsed = json.loads(body_bytes.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                parsed = {}
        if (
            proc.returncode == 0
            and ok_http
            and parsed.get("state") == "uploaded"
            and int(parsed.get("size", -1)) == expected_size
        ):
            return parsed

        err_tail = (proc.stderr or b"")[-300:].decode("utf-8", errors="replace")
        body_tail = body_bytes[-300:].decode("utf-8", errors="replace")
        print(
            f"[upload] {name} 第 {attempt + 1}/{retries} 次未成功"
            f"（curl={proc.returncode} http={status_text} {err_tail} {body_tail}），将清理重传…",
            flush=True,
        )
        time.sleep(3 * (attempt + 1))
    raise RuntimeError(f"上传 Release 资产 {name} 多次失败")


def find_uploaded_asset(repo: str, release_id: int, name: str, token: str) -> dict:
    matches = [
        a
        for a in list_release_assets(repo, release_id, token)
        if a.get("name") == name and a.get("state") == "uploaded"
    ]
    if not matches:
        raise RuntimeError(f"草稿 Release {release_id} 中找不到已上传资产 {name}")
    return matches[-1]
