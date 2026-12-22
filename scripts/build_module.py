import os
import shutil
import subprocess
import sys
import zipfile

REPO_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ASSETS_DIR = os.environ.get("ASHFLOW_ASSETS", os.path.join(REPO_DIR, "assets"))
DIST_DIR = os.path.join(REPO_DIR, "dist")
STAGE_DIR = os.path.join(DIST_DIR, "stage")
VERSION = "v2.3.2"
VERSION_CODE = 20302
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
        """id=ashflow
name=FlowGate 分流代理
version=v2.3.2
versionCode=20302
author=AshJuly
description=按应用与网站域名分流的透明代理：mihomo + TPROXY，支持订阅导入、域名自动分流，不占用系统 VPN 通道。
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

# 软重启时旧 daemon/mihomo（setsid 脱离）可能残留，先按完整路径清理，
# 避免新旧实例并发抢端口/重复加规则卡开机动画。daemon 自身也有单实例锁兜底。
if command -v pkill >/dev/null 2>&1; then
  pkill -f "$MODDIR/bin/flowgate service" 2>/dev/null
  pkill -f "$MODDIR/bin/mihomo" 2>/dev/null
  sleep 1
  pkill -9 -f "$MODDIR/bin/flowgate service" 2>/dev/null
  pkill -9 -f "$MODDIR/bin/mihomo" 2>/dev/null
fi

export GOGC=25
export GOMEMLIMIT=12MiB

# 后台等 sys.boot_completed=1 再拉起 daemon（最多 120s，不阻塞
# late_start 返回）。软重启该属性恒为 1，主要靠 daemon 内的
# system_server 稳定检测延后装规则，避免卡开机动画。
if command -v setsid >/dev/null 2>&1; then
  setsid sh -c '
    i=0
    while [ "$(getprop sys.boot_completed 2>/dev/null)" != "1" ] && [ "$i" -lt 60 ]; do
      sleep 2
      i=$((i + 1))
    done
    exec "$1" service
  ' sh "$BIN" >>"$DATA_DIR/runtime/boot.log" 2>&1 </dev/null &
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
ui_print "  FlowGate 分流代理 v2.3.2"
ui_print "  作者：AshJuly"
ui_print "  Go 守护进程 + mihomo 内核"
ui_print "****************************************"

MACHINE="$(uname -m 2>/dev/null)"
case "$MACHINE" in
  aarch64|arm64) ;;
  *) abort "当前架构为 $MACHINE，FlowGate 仅支持 arm64 设备" ;;
esac

for f in bin/mihomo bin/flowgate service.sh uninstall.sh action.sh; do
  if [ -f "$MODPATH/$f" ]; then
    set_perm "$MODPATH/$f" 0 0 0755 2>/dev/null || chmod 0755 "$MODPATH/$f" 2>/dev/null || true
  fi
done

mkdir -p /data/adb/ashflow/runtime /data/adb/ashflow/subs
chmod 0700 /data/adb/ashflow /data/adb/ashflow/runtime /data/adb/ashflow/subs

if [ -f "$MODPATH/bin/flowgate" ]; then
  chmod 0755 "$MODPATH/bin/flowgate" 2>/dev/null || true
  "$MODPATH/bin/flowgate" init >/dev/null 2>&1 || ui_print "! 配置将在首次开机时初始化"
fi

if [ -d "/data/adb/modules/ksu_proxy" ] && [ ! -f "/data/adb/modules/ksu_proxy/disable" ]; then
  ui_print "! 检测到旧版 ksu_proxy 模块，建议停用或卸载旧模块后重启，可通过备份一键导入旧配置"
fi

# 热更新：旧守护进程在运行时直接切换到新版本，无需重启
OLD_PID="$(cat /data/adb/ashflow/runtime/daemon.pid 2>/dev/null)"
if [ -n "$OLD_PID" ] && kill -0 "$OLD_PID" 2>/dev/null; then
  ui_print "- 检测到正在运行的旧版本，热切换到新版本..."
  kill "$OLD_PID" 2>/dev/null
  # 等旧进程真正退出（最多 5s）再启动新版，避免新旧并发抢端口
  i=0
  while kill -0 "$OLD_PID" 2>/dev/null && [ "$i" -lt 5 ]; do
    sleep 1
    i=$((i + 1))
  done
  kill -9 "$OLD_PID" 2>/dev/null
  # 清理残留 mihomo 内核（新 daemon 启动时也会再清一遍兜底）
  if command -v pkill >/dev/null 2>&1; then
    pkill -f "/bin/mihomo" 2>/dev/null
    sleep 1
    pkill -9 -f "/bin/mihomo" 2>/dev/null
  fi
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
OLD_PID="$(cat "$DATA_DIR/runtime/daemon.pid" 2>/dev/null)"
if [ -n "$OLD_PID" ] && kill -0 "$OLD_PID" 2>/dev/null; then
  kill "$OLD_PID" 2>/dev/null
  i=0
  while kill -0 "$OLD_PID" 2>/dev/null && [ "$i" -lt 5 ]; do
    sleep 1
    i=$((i + 1))
  done
  kill -9 "$OLD_PID" 2>/dev/null
fi
if command -v pkill >/dev/null 2>&1; then
  pkill -f "$MODDIR/bin/mihomo" 2>/dev/null
  sleep 1
  pkill -9 -f "$MODDIR/bin/mihomo" 2>/dev/null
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
