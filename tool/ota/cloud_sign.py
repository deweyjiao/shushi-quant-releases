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

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from ota_common import (
    APPLICATION_ID,
    EXPECTED_CERT_SHA256,
    LATEST_MANIFEST_URL,
    MANIFEST_ASSET_NAME,
    META_ASSET_NAME,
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

        manifest = build_manifest(meta, package_results)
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
