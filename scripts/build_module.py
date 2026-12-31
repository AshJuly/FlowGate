import json
import os
import shutil
import subprocess
import sys
import zipfile

REPO_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ASSETS_DIR = os.environ.get("ASHFLOW_ASSETS", os.path.join(REPO_DIR, "assets"))
DIST_DIR = os.path.join(REPO_DIR, "dist")
STAGE_DIR = os.path.join(DIST_DIR, "stage")
VERSION = "v2.8.1"
VERSION_CODE = 20801
GITHUB_REPO = os.environ.get("ASHFLOW_GITHUB_REPO", "AshJuly/FlowGate")
GITHUB_BRANCH = os.environ.get("ASHFLOW_GITHUB_BRANCH", "main")
UPDATE_JSON_URL = os.environ.get(
    "ASHFLOW_UPDATE_JSON",
    f"https://raw.githubusercontent.com/{GITHUB_REPO}/{GITHUB_BRANCH}/update.json",
)
OUT_ZIP = os.environ.get(
    "ASHFLOW_OUT", os.path.join(REPO_DIR, "dist", f"FlowGate-{VERSION}-AshJuly.zip")
)


def write_lf(rel_path: str, content: str) -> None:
    p = os.path.join(STAGE_DIR, rel_path)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as f:
        f.write(content.replace("\r\n", "\n").encode("utf-8"))


def build_go_arm64(out_bin: str) -> None:
    env = os.environ.copy()
    env["PATH"] = env.get("PATH", "")
    env["GOOS"] = "linux"
    env["GOARCH"] = "arm64"
    env["CGO_ENABLED"] = "0"
    os.makedirs(os.path.dirname(out_bin), exist_ok=True)
    go_exe = shutil.which("go") or "go"
    cmd = [
        go_exe,
        "build",
        "-trimpath",
        "-ldflags=-s -w",
        "-o",
        out_bin,
        "./cmd/flowgate",
    ]
    print("Running:", " ".join(cmd))
    subprocess.run(cmd, cwd=REPO_DIR, env=env, check=True)


def main() -> None:
    if os.path.exists(STAGE_DIR):
        shutil.rmtree(STAGE_DIR)
    os.makedirs(STAGE_DIR, exist_ok=True)

    # 1. Cross-compile flowgate (linux/arm64)
    build_go_arm64(os.path.join(STAGE_DIR, "bin", "flowgate"))

    # 2. Copy static runtime assets (mihomo, cacert, license, WebUI)
    for rel in ["bin/mihomo", "etc/cacert.pem", "LICENSE-mihomo", "THIRD_PARTY.md"]:
        src = os.path.join(ASSETS_DIR, rel)
        dst = os.path.join(STAGE_DIR, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copy2(src, dst)

    os.makedirs(os.path.join(STAGE_DIR, "webroot"), exist_ok=True)
    shutil.copy2(
        os.path.join(REPO_DIR, "cmd", "flowgate", "webroot", "index.html"),
        os.path.join(STAGE_DIR, "webroot", "index.html"),
    )
    shutil.copy2(
        os.path.join(REPO_DIR, "README.md"),
        os.path.join(STAGE_DIR, "README.md"),
    )

    # 3. Generate module metadata & scripts (pure LF)
    write_lf(
        "module.prop",
        f"""id=ashflow
name=FlowGate 分流代理
version={VERSION}
versionCode={VERSION_CODE}
author=AshJuly
description=按应用与网站域名分流的透明代理：mihomo + TPROXY，支持订阅导入、域名自动分流，不占用系统 VPN 通道。
updateJson={UPDATE_JSON_URL}
""",
    )

    write_lf(
        "service.sh",
        """#!/system/bin/sh
MODDIR=${0%/*}
DATA_DIR=/data/adb/ashflow
BIN="$MODDIR/bin/flowgate"

mkdir -p "$DATA_DIR/runtime" 2>/dev/null
chmod 0700 "$DATA_DIR" "$DATA_DIR/runtime" 2>/dev/null
[ -f "$BIN" ] && chmod 0755 "$BIN" 2>/dev/null
[ -f "$MODDIR/bin/mihomo" ] && chmod 0755 "$MODDIR/bin/mihomo" 2>/dev/null

if [ ! -x "$BIN" ]; then
  echo "[service] missing binary: $BIN" >>"$DATA_DIR/runtime/boot.log" 2>/dev/null
  exit 1
fi

export GOGC=25
export GOMEMLIMIT=12MiB

if command -v setsid >/dev/null 2>&1; then
  setsid "$BIN" service >>"$DATA_DIR/runtime/boot.log" 2>&1 </dev/null &
else
  "$BIN" service >>"$DATA_DIR/runtime/boot.log" 2>&1 </dev/null &
fi
""",
    )

    write_lf(
        "customize.sh",
        """#!/system/bin/sh
SKIPUNZIP=0

ui_print "****************************************"
ui_print "  FlowGate 分流代理 """ + VERSION + """"
ui_print "  作者：AshJuly"
ui_print "  Go 守护进程 + mihomo 内核"
ui_print "****************************************"

MACHINE="$(uname -m 2>/dev/null)"
case "$MACHINE" in
  aarch64|arm64) ;;
  *) abort "当前架构为 $MACHINE，FlowGate 仅支持 arm64 设备" ;;
esac

for f in bin/mihomo bin/flowgate service.sh uninstall.sh action.sh emulated-soft-reboot.sh; do
  if [ -f "$MODPATH/$f" ]; then
    set_perm "$MODPATH/$f" 0 0 0755 2>/dev/null || chmod 0755 "$MODPATH/$f" 2>/dev/null || true
  fi
done

# 同步软重启清理钩子到已安装模块目录，确保本次升级后立即软重启时 ksud 也能在 stop/netd 重启前清理规则与内核
if [ -d "/data/adb/modules/ashflow" ] && [ -f "$MODPATH/emulated-soft-reboot.sh" ]; then
  cp -f "$MODPATH/emulated-soft-reboot.sh" /data/adb/modules/ashflow/emulated-soft-reboot.sh 2>/dev/null || true
  chmod 0755 /data/adb/modules/ashflow/emulated-soft-reboot.sh 2>/dev/null || true
fi

mkdir -p /data/adb/ashflow/runtime /data/adb/ashflow/subs
chmod 0700 /data/adb/ashflow /data/adb/ashflow/runtime /data/adb/ashflow/subs

if [ -f "$MODPATH/bin/flowgate" ]; then
  chmod 0755 "$MODPATH/bin/flowgate" 2>/dev/null || true
  "$MODPATH/bin/flowgate" init >/dev/null 2>&1 || ui_print "! 配置将在首次开机时初始化"
fi

CONFLICT_LIST=""
for mod_dir in /data/adb/modules/*; do
  [ -d "$mod_dir" ] || continue
  mod_id="${mod_dir##*/}"
  [ "$mod_id" = "ashflow" ] && continue
  [ -f "$mod_dir/disable" ] && continue
  [ -f "$mod_dir/remove" ] && continue
  prop_text=""
  [ -f "$mod_dir/module.prop" ] && prop_text="$(cat "$mod_dir/module.prop" 2>/dev/null)"
  combined="$(printf '%s %s' "$mod_id" "$prop_text" | tr 'A-Z' 'a-z')"
  case "$combined" in
    *ksu_proxy*|*box_for_root*|*box4magisk*|*box4ksu*|*clash*|*mihomo*|*sing-box*|*singbox*|*surfboard*|*flowgate*|*tproxy*|*v2ray*|*xray*)
      if [ -z "$CONFLICT_LIST" ]; then
        CONFLICT_LIST="$mod_id"
      else
        CONFLICT_LIST="$CONFLICT_LIST, $mod_id"
      fi
      ;;
  esac
done
if [ -n "$CONFLICT_LIST" ]; then
  ui_print "! 警告：检测到可能冲突的透明代理模块: $CONFLICT_LIST"
  ui_print "! 请先停用或卸载上述模块并重启，避免 8077/17890-17894/19090 端口冲突"
fi

# 热更新：旧守护进程在运行时直接切换到新版本，无需重启
if [ -f /data/adb/ashflow/runtime/daemon.pid ] && kill -0 "$(cat /data/adb/ashflow/runtime/daemon.pid 2>/dev/null)" 2>/dev/null; then
  ui_print "- 检测到正在运行的旧版本，热切换到新版本..."
  kill "$(cat /data/adb/ashflow/runtime/daemon.pid)" 2>/dev/null
  sleep 1
  export GOGC=25
  export GOMEMLIMIT=12MiB
  if command -v setsid >/dev/null 2>&1; then
    setsid "$MODPATH/bin/flowgate" service >>/data/adb/ashflow/runtime/boot.log 2>&1 </dev/null &
  else
    "$MODPATH/bin/flowgate" service >>/data/adb/ashflow/runtime/boot.log 2>&1 </dev/null &
  fi
  ui_print "- 热切换完成，WebUI 界面更新需重启或软重启后生效"
fi

ui_print "- 已安装 FlowGate 与 mihomo v1.19.34"
ui_print "- 首次安装请重启设备以激活服务；升级可热切换"
ui_print "- 重启后可在 KernelSU 管理器打开 WebUI 或访问 http://127.0.0.1:8077"
ui_print "****************************************"
""",
    )

    write_lf(
        "action.sh",
        """#!/system/bin/sh
MODDIR=${0%/*}
DATA_DIR=/data/adb/ashflow
BIN="$MODDIR/bin/flowgate"
echo "重启 FlowGate 服务..."
if [ -f "$DATA_DIR/runtime/daemon.pid" ]; then
  kill "$(cat "$DATA_DIR/runtime/daemon.pid")" 2>/dev/null
  sleep 1
fi
export GOGC=25
export GOMEMLIMIT=12MiB
if command -v setsid >/dev/null 2>&1; then
  setsid "$BIN" service >>"$DATA_DIR/runtime/boot.log" 2>&1 </dev/null &
else
  "$BIN" service >>"$DATA_DIR/runtime/boot.log" 2>&1 </dev/null &
fi
sleep 2
echo "已重启，可打开 WebUI 查看状态"
""",
    )

    write_lf(
        "emulated-soft-reboot.sh",
        """#!/system/bin/sh
# SukiSU Nova / KernelSU emulated soft-reboot hook:
# Runs BEFORE `stop`, `post-fs-data` (modules_update swap), and `netd` restart.
# Cleanly stops flowgate + mihomo and clears all ASH_FLW_* iptables/ip6tables rules fail-open.
MODDIR=${0%/*}
DATA_DIR=/data/adb/ashflow
BIN="$MODDIR/bin/flowgate"
if [ -x "/data/adb/modules_update/ashflow/bin/flowgate" ]; then
  BIN="/data/adb/modules_update/ashflow/bin/flowgate"
fi

if [ -x "$BIN" ]; then
  "$BIN" soft-reboot-stop >>"$DATA_DIR/runtime/boot.log" 2>&1 || true
elif [ -f "$DATA_DIR/runtime/daemon.pid" ]; then
  kill "$(cat "$DATA_DIR/runtime/daemon.pid" 2>/dev/null)" 2>/dev/null || true
  sleep 1
fi
""",
    )

    write_lf(
        "uninstall.sh",
        """#!/system/bin/sh
MODDIR=${0%/*}
DATA_DIR=/data/adb/ashflow
BIN="$MODDIR/bin/flowgate"

[ -f "$BIN" ] && chmod 0755 "$BIN" 2>/dev/null || true
[ -x "$BIN" ] && "$BIN" uninstall >/dev/null 2>&1 || true
rm -rf "$DATA_DIR"
""",
    )

    exec_files = {
        "bin/mihomo",
        "bin/flowgate",
        "service.sh",
        "uninstall.sh",
        "action.sh",
        "customize.sh",
        "emulated-soft-reboot.sh",
    }

    with zipfile.ZipFile(
        OUT_ZIP, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9
    ) as zf:
        for root, dirs, files in os.walk(STAGE_DIR):
            dirs.sort()
            files.sort()
            for fn in files:
                full = os.path.join(root, fn)
                rel = os.path.relpath(full, STAGE_DIR).replace("\\", "/")
                zi = zipfile.ZipInfo(rel)
                zi.create_system = 3
                zi.compress_type = zipfile.ZIP_DEFLATED
                mode = 0o100755 if rel in exec_files else 0o100644
                zi.external_attr = mode << 16
                with open(full, "rb") as f:
                    zf.writestr(zi, f.read(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)

    print("Built:", OUT_ZIP, "size:", os.path.getsize(OUT_ZIP))

    # 4. Generate Magisk / KernelSU / SukiSU manager update.json
    zip_name = os.path.basename(OUT_ZIP)
    update_meta = {
        "version": VERSION,
        "versionCode": VERSION_CODE,
        "zipUrl": f"https://github.com/{GITHUB_REPO}/releases/download/{VERSION}/{zip_name}",
        "changelog": f"https://raw.githubusercontent.com/{GITHUB_REPO}/{GITHUB_BRANCH}/CHANGELOG.md",
    }
    update_bytes = (json.dumps(update_meta, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    for dst in (os.path.join(REPO_DIR, "update.json"), os.path.join(DIST_DIR, "update.json")):
        with open(dst, "wb") as uf:
            uf.write(update_bytes)
    print("Wrote update.json ->", os.path.join(REPO_DIR, "update.json"))
    with zipfile.ZipFile(OUT_ZIP, "r") as zf:
        bad = zf.testzip()
        print("testzip:", bad)
        if bad is not None:
            sys.exit(1)
        for info in zf.infolist():
            perm = oct((info.external_attr >> 16) & 0o777)
            has_crlf = False
            if info.filename.endswith((".sh", ".prop")):
                has_crlf = b"\r\n" in zf.read(info.filename)
            print(f"{info.filename:28s} {info.file_size:10d} perm={perm} crlf={has_crlf}")


if __name__ == "__main__":
    main()
