"""在 GitHub Actions 中运行的云端签名与原子发布脚本。

只读取草稿 Release 中的未签名 APK 与 ota-release-meta.json，用仓库 Secrets 签名，
核对正式证书指纹后再生成 SHA-256 清单，最后原子发布 Release。
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from ota_common import (
    APPLICATION_ID,
    EXPECTED_CERT_SHA256,
    LATEST_MANIFEST_URL,
    MANIFEST_ASSET_NAME,
    META_ASSET_NAME,
    OUTPUT_ASSET_NAMES,
    PATCH_FORMAT_HDIFF_WD,
    SHA256_RE,
    SIGNER_TAG_PREFIX,
    asset_download_url,
    build_manifest,
    download_asset_to_file,
    delete_assets_by_name,
    api_request,
    find_uploaded_asset,
    manifest_to_json_bytes,
    parse_badging,
    parse_signer_certs,
    patch_asset_name,
    sha256_file,
    upload_asset,
)


def _version_key(path: str) -> tuple[int, ...]:
    name = os.path.basename(os.path.dirname(path))
    parts: list[int] = []
    for seg in name.split("."):
        digits = "".join(ch for ch in seg if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts)


def find_sdk_tool(name: str) -> str:
    roots = [
        os.environ.get("ANDROID_HOME", ""),
        os.environ.get("ANDROID_SDK_ROOT", ""),
        "/usr/local/lib/android/sdk",
    ]
    candidates: list[str] = []
    for root in roots:
        if not root:
            continue
        bt_root = os.path.join(root, "build-tools")
        if not os.path.isdir(bt_root):
            continue
        for ver in os.listdir(bt_root):
            p = os.path.join(bt_root, ver, name)
            if os.path.isfile(p):
                candidates.append(p)
    if not candidates:
        raise RuntimeError(f"找不到 Android build-tools 工具 {name}")
    candidates.sort(key=_version_key, reverse=True)
    chosen = candidates[0]
    if os.access(chosen, os.X_OK):
        return chosen
    try:
        os.chmod(chosen, 0o755)
        return chosen
    except OSError:
        pass
    # GitHub runner 的 SDK 可能是只读的；复制到临时目录再赋可执行权限。
    copy_dir = tempfile.mkdtemp(prefix="ota-tool-")
    dest = os.path.join(copy_dir, name)
    shutil.copy2(chosen, dest)
    os.chmod(dest, 0o755)
    return dest


def run_checked(cmd: list[str], timeout: int = 1200) -> str:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        tail = ((proc.stderr or "") + "\n" + (proc.stdout or ""))[-1500:]
        raise RuntimeError(f"命令执行失败 ({proc.returncode}): {cmd[0]} {cmd[1]}\n{tail}")
    return (proc.stdout or "") + "\n" + (proc.stderr or "")


def public_fetch_json(url: str, timeout: int = 60) -> dict:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "ShushiQuant-OTA-PublicCheck", "Cache-Control": "no-cache"},
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        if resp.status != 200:
            raise RuntimeError(f"公开地址返回 HTTP {resp.status}: {url}")
        raw = resp.read()
        return json.loads(raw.decode("utf-8"))


def assert_manifest_matches(remote: dict, expected: dict) -> None:
    """回读清单的每个架构包必须与刚签名的结果逐项一致。"""
    for abi, pkg in expected["packages"].items():
        rpkg = remote.get("packages", {}).get(abi)
        if not isinstance(rpkg, dict):
            raise RuntimeError(f"{abi} 清单包缺失")
        if rpkg.get("sha256") != pkg["sha256"]:
            raise RuntimeError(f"{abi} 清单 sha256 不一致")
        if int(rpkg.get("size", -1)) != int(pkg["size"]):
            raise RuntimeError(f"{abi} 清单 size 不一致")
        if int(rpkg.get("versionCode", -1)) != int(pkg["versionCode"]):
            raise RuntimeError(f"{abi} 清单 versionCode 不一致")
        expected_patches = pkg.get("patches") or []
        remote_patches = rpkg.get("patches") or []
        if not isinstance(remote_patches, list) or len(remote_patches) != len(expected_patches):
            raise RuntimeError(f"{abi} 清单补丁数量不一致")
        for ep in expected_patches:
            from_sha = str(ep.get("fromSha256", "")).lower()
            match = next(
                (
                    rp for rp in remote_patches
                    if isinstance(rp, dict)
                    and str(rp.get("fromSha256", "")).lower() == from_sha
                ),
                None,
            )
            if match is None:
                raise RuntimeError(f"{abi} 清单缺少补丁 fromSha256={from_sha}")
            for field in ("toSha256", "format", "sha256"):
                if str(match.get(field, "")).lower() != str(ep.get(field, "")).lower():
                    raise RuntimeError(f"{abi} 清单补丁 {field} 不一致")
            if int(match.get("size", -1)) != int(ep.get("size", -2)):
                raise RuntimeError(f"{abi} 清单补丁 size 不一致")
            if not match.get("urls"):
                raise RuntimeError(f"{abi} 清单补丁缺少下载地址")


def find_patch_tool(env_name: str, binary_name: str) -> str:
    candidate = (os.environ.get(env_name) or "").strip() or shutil.which(binary_name) or ""
    if not candidate or not os.path.isfile(candidate):
        raise RuntimeError(
            f"找不到 {binary_name}：请在签名工作流安装 HDiffPatch，并设置 {env_name} 或 PATH"
        )
    if not os.access(candidate, os.X_OK):
        try:
            os.chmod(candidate, 0o755)
        except OSError:
            pass
    return candidate


def get_published_release(repo: str, tag: str, token: str) -> dict:
    encoded = urllib.parse.quote(tag, safe="")
    release = api_request("GET", f"/repos/{repo}/releases/tags/{encoded}", token)
    if release.get("draft") or release.get("prerelease"):
        raise RuntimeError(f"patch-from {tag} 必须是已发布的正式 Release")
    return release


def download_named_asset(repo: str, release_id: int, name: str, token: str, dest: str) -> dict:
    asset = find_uploaded_asset(repo, release_id, name, token)
    download_asset_to_file(asset, dest, token)
    return asset


def build_patch_for_old_tag(
    repo: str,
    release_tag: str,
    abi: str,
    old_tag: str,
    new_apk: str,
    new_sha256: str,
    token: str,
    work: str,
    hdiffz: str,
    hpatchz: str,
) -> tuple[dict, str, str] | None:
    old_release = get_published_release(repo, old_tag, token)
    old_release_id = int(old_release["id"])
    safe_tag = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in old_tag)
    old_manifest_path = os.path.join(work, f"old-manifest-{safe_tag}.json")
    download_named_asset(repo, old_release_id, MANIFEST_ASSET_NAME, token, old_manifest_path)
    with open(old_manifest_path, encoding="utf-8") as f:
        old_manifest = json.load(f)
    old_pkg = (old_manifest.get("packages") or {}).get(abi)
    if not isinstance(old_pkg, dict):
        raise RuntimeError(f"旧版本 {old_tag} 没有 {abi} 的清单包")
    old_sha = str(old_pkg.get("sha256", "")).lower()
    if not SHA256_RE.match(old_sha):
        raise RuntimeError(f"旧版本 {old_tag} 的 {abi} SHA-256 无效")
    if old_sha == new_sha256.lower():
        print(f"[patch] {abi} {old_tag} 与新包字节相同，跳过补丁", flush=True)
        return None
    old_size = int(old_pkg.get("size", -1))
    old_apk_name = OUTPUT_ASSET_NAMES.get(abi, f"shushi-{abi}.apk")
    old_apk_path = os.path.join(work, f"old-{safe_tag}-{abi}.apk")
    download_named_asset(repo, old_release_id, old_apk_name, token, old_apk_path)
    if os.path.getsize(old_apk_path) != old_size:
        raise RuntimeError(f"旧版本 {old_tag} 的 {abi} APK 大小与清单不一致")
    if sha256_file(old_apk_path) != old_sha:
        raise RuntimeError(f"旧版本 {old_tag} 的 {abi} APK SHA-256 与清单不一致")

    patch_name = patch_asset_name(abi, old_sha, new_sha256)
    patch_path = os.path.join(work, patch_name)
    print(f"[patch] 生成 {abi} {old_tag} -> {new_sha256[:12]}", flush=True)
    run_checked(
        [
            hdiffz, "-s-64", "-WD", "-d", "-f", "-p-2",
            old_apk_path, new_apk, patch_path,
        ],
        timeout=3600,
    )
    if not os.path.isfile(patch_path) or os.path.getsize(patch_path) <= 0:
        raise RuntimeError(f"hdiffz 未生成有效补丁：{patch_name}")
    reconstructed = os.path.join(work, f"recon-{safe_tag}-{abi}.apk")
    run_checked(
        [hpatchz, "-f", "-p-2", old_apk_path, patch_path, reconstructed],
        timeout=3600,
    )
    if sha256_file(reconstructed) != new_sha256.lower():
        raise RuntimeError(f"补丁合成结果 SHA-256 与新签名 APK 不一致：{patch_name}")
    patch_size = os.path.getsize(patch_path)
    patch_sha = sha256_file(patch_path)
    entry = {
        "fromSha256": old_sha,
        "toSha256": new_sha256.lower(),
        "format": PATCH_FORMAT_HDIFF_WD,
        "urls": [asset_download_url(repo, release_tag, patch_name)],
        "size": patch_size,
        "sha256": patch_sha,
    }
    old_version_code = int(old_pkg.get("versionCode", 0) or 0)
    if old_version_code > 0:
        entry["fromVersionCode"] = old_version_code
    old_version_name = str(old_pkg.get("versionName", "")).strip()
    if old_version_name:
        entry["fromVersionName"] = old_version_name
    return entry, patch_path, patch_name


def main() -> int:
    repo = os.environ["GITHUB_REPOSITORY"]
    token = os.environ.get("GH_TOKEN") or os.environ["GITHUB_TOKEN"]
    # workflow_dispatch 通过 RELEASE_TAG 输入指定草稿 Release；
    # 兼容旧的一次性 ota-sign-* tag 触发方式。
    release_tag = (os.environ.get("RELEASE_TAG") or "").strip()
    if not release_tag:
        ref_name = os.environ.get("GITHUB_REF_NAME") or ""
        if ref_name.startswith(SIGNER_TAG_PREFIX):
            release_tag = ref_name[len(SIGNER_TAG_PREFIX):]
    if not release_tag:
        raise RuntimeError("缺少 RELEASE_TAG 输入")

    for name in ("SIGNING_KEY", "KEY_STORE_PASSWORD", "KEY_ALIAS", "KEY_PASSWORD"):
        if not os.environ.get(name):
            raise RuntimeError(f"缺少仓库 Secrets: {name}")

    releases = api_request("GET", f"/repos/{repo}/releases?per_page=100", token)
    drafts = [
        r for r in releases if r.get("tag_name") == release_tag and r.get("draft")
    ]
    if not drafts:
        raise RuntimeError(f"找不到 tag={release_tag} 的草稿 Release（拒绝修改已发布 Release）")
    drafts.sort(key=lambda r: r.get("created_at", ""), reverse=True)
    release = drafts[0]
    release_id = int(release["id"])
    print(f"[sign] release_id={release_id} tag={release_tag}", flush=True)

    work = tempfile.mkdtemp(prefix="ota-sign-")
    try:
        meta_asset = find_uploaded_asset(repo, release_id, META_ASSET_NAME, token)
        meta_path = os.path.join(work, META_ASSET_NAME)
        download_asset_to_file(meta_asset, meta_path, token)
        with open(meta_path, encoding="utf-8") as f:
            meta = json.load(f)
        if meta.get("releaseTag") != release_tag or meta.get("repo") != repo:
            raise RuntimeError("meta 中的 releaseTag/repo 与触发参数不一致")

        expected_cert = str(meta.get("expectedCertSha256") or EXPECTED_CERT_SHA256).lower()
        if not SHA256_RE.match(expected_cert):
            raise RuntimeError("expectedCertSha256 格式无效")

        ks_path = os.path.join(work, "release-key.jks")
        with open(ks_path, "wb") as f:
            f.write(base64.b64decode(os.environ["SIGNING_KEY"]))
        os.chmod(ks_path, 0o600)

        apksigner = find_sdk_tool("apksigner")
        aapt = find_sdk_tool("aapt")

        package_results: dict[str, dict] = {}
        signed_by_abi: dict[str, str] = {}
        temp_asset_names: set[str] = {META_ASSET_NAME}
        for abi, spec in meta["packages"].items():
            input_name = spec["inputAsset"]
            output_name = spec["outputAsset"]
            temp_asset_names.add(input_name)

            input_asset = find_uploaded_asset(repo, release_id, input_name, token)
            unsigned_path = os.path.join(work, f"unsigned-{abi}.apk")
            signed_path = os.path.join(work, f"signed-{abi}.apk")
            download_asset_to_file(input_asset, unsigned_path, token)

            run_checked(
                [
                    apksigner,
                    "sign",
                    "--ks",
                    ks_path,
                    "--ks-key-alias",
                    os.environ["KEY_ALIAS"],
                    "--ks-pass",
                    "env:KEY_STORE_PASSWORD",
                    "--key-pass",
                    "env:KEY_PASSWORD",
                    "--in",
                    unsigned_path,
                    "--out",
                    signed_path,
                ]
            )

            verify_out = run_checked(
                [apksigner, "verify", "--print-certs", signed_path]
            )
            certs = parse_signer_certs(verify_out)
            if certs != {expected_cert}:
                raise RuntimeError(
                    f"{abi} 签名证书指纹不符: 期望 {expected_cert}，实际 {sorted(certs)}"
                )

            badging_out = run_checked([aapt, "dump", "badging", signed_path])
            badging = parse_badging(badging_out)
            if badging["packageName"] != APPLICATION_ID:
                raise RuntimeError(f"{abi} 包名异常: {badging['packageName']}")

            size = os.path.getsize(signed_path)
            sha = sha256_file(signed_path)
            package_results[abi] = {
                "versionCode": badging["versionCode"],
                "versionName": badging["versionName"],
                "outputAsset": output_name,
                "size": size,
                "sha256": sha,
            }

            local_signed_for_upload = os.path.join(work, output_name)
            shutil.copy2(signed_path, local_signed_for_upload)
            print(f"[sign] {abi} 签名完成 vc={badging['versionCode']} size={size} sha256={sha}", flush=True)
            upload_asset(
                repo,
                release_id,
                output_name,
                local_signed_for_upload,
                "application/vnd.android.package-archive",
                token,
            )
            signed_by_abi[abi] = signed_path

        patch_results: dict[str, list[dict]] = {}
        patch_from_tags: list[str] = []
        raw_patch_tags = meta.get("patchFromTags") or []
        if not isinstance(raw_patch_tags, list):
            raise RuntimeError("meta.patchFromTags 必须是数组")
        for raw_tag in raw_patch_tags:
            old_tag = str(raw_tag).strip()
            if old_tag and old_tag != release_tag and old_tag not in patch_from_tags:
                patch_from_tags.append(old_tag)
        if patch_from_tags:
            hdiffz = find_patch_tool("HDIFFZ", "hdiffz")
            hpatchz = find_patch_tool("HPATCHZ", "hpatchz")
            for abi, signed_path in signed_by_abi.items():
                for old_tag in patch_from_tags:
                    built = build_patch_for_old_tag(
                        repo,
                        release_tag,
                        abi,
                        old_tag,
                        signed_path,
                        package_results[abi]["sha256"],
                        token,
                        work,
                        hdiffz,
                        hpatchz,
                    )
                    if built is None:
                        continue
                    entry, patch_path, patch_name = built
                    upload_asset(
                        repo,
                        release_id,
                        patch_name,
                        patch_path,
                        "application/octet-stream",
                        token,
                    )
                    patch_results.setdefault(abi, []).append(entry)
                    print(
                        f"[patch] 已上传 {patch_name} size={entry['size']} "
                        f"from={old_tag} to={release_tag}",
                        flush=True,
                    )

        manifest = build_manifest(meta, package_results, patch_results)
        manifest_path = os.path.join(work, MANIFEST_ASSET_NAME)
        with open(manifest_path, "wb") as f:
            f.write(manifest_to_json_bytes(manifest))
        upload_asset(
            repo,
            release_id,
            MANIFEST_ASSET_NAME,
            manifest_path,
            "application/json",
            token,
        )

        delete_assets_by_name(repo, release_id, temp_asset_names, token)

        publish = bool(meta.get("publish", True))
        prerelease = bool(meta.get("prerelease", False))
        if publish:
            api_request(
                "PATCH",
                f"/repos/{repo}/releases/{release_id}",
                token,
                body={
                    "draft": False,
                    "prerelease": prerelease,
                    "name": meta.get("title") or release_tag,
                    "body": meta.get("notes") or "",
                    "make_latest": "false" if prerelease else "true",
                },
            )

        if publish:
            pinned_manifest_url = asset_download_url(repo, release_tag, MANIFEST_ASSET_NAME)
            last_verify_error: Exception | None = None
            for _ in range(12):
                try:
                    remote_manifest = public_fetch_json(pinned_manifest_url)
                    assert_manifest_matches(remote_manifest, manifest)
                    last_verify_error = None
                    break
                except Exception as e:  # noqa: BLE001
                    last_verify_error = e
                    time.sleep(5)
            if last_verify_error is not None:
                raise RuntimeError(f"发布后公开清单校验失败: {last_verify_error}")
        else:
            # 草稿 Release 的资产不对外公开（公开下载地址会 404），
            # 改为带 token 通过 API 下载回读并校验清单。
            draft_verify_path = os.path.join(work, "manifest-draft-verify.json")
            download_asset_to_file(
                find_uploaded_asset(repo, release_id, MANIFEST_ASSET_NAME, token),
                draft_verify_path,
                token,
            )
            with open(draft_verify_path, encoding="utf-8") as f:
                assert_manifest_matches(json.load(f), manifest)

        if publish and not prerelease:
            latest_manifest = None
            for _ in range(12):
                try:
                    candidate = public_fetch_json(LATEST_MANIFEST_URL)
                    if candidate.get("tagName") == release_tag:
                        latest_manifest = candidate
                        break
                except Exception:  # noqa: BLE001
                    pass
                time.sleep(5)
            if latest_manifest is None:
                raise RuntimeError("releases/latest 未指向本次发布的 ota-update.json")

        summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary_path:
            lines = [
                "## OTA 云端签名完成",
                "",
                f"- Release tag: `{release_tag}`",
                f"- versionName: `{manifest['versionName']}`",
                f"- 模式: {'正式发布' if publish and not prerelease else ('预发布' if prerelease else '仅签名草稿（不发布）')}",
                f"- 签名证书 SHA-256: `{expected_cert}`",
                "",
            ]
            for abi, pkg in manifest["packages"].items():
                lines.append(
                    f"- `{abi}`: versionCode `{pkg['versionCode']}`，"
                    f"size `{pkg['size']}`，sha256 `{pkg['sha256'][:16]}…`"
                )
            with open(summary_path, "a", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")

        print(f"[sign] 全部完成: https://github.com/{repo}/releases/tag/{release_tag}", flush=True)
        return 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
