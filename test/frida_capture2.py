#!/usr/bin/env python3
"""Capture BattleEye launcher <-> BEService pipe protocol, v2 (more hooks)."""
import frida
import sys
import time

EXE = r"D:\GTA5\Grand Theft Auto V Enhanced\GTA5_Enhanced_BE.exe"
ARGS = [
    EXE,
    "-fromRGL",
    "-scDiscordClientId=1329870933695135785",
    "-rglLanguage=en-US",
    "-enableCrashpad",
    "-useNativeInputSupport",
]
OUT = r"C:\Users\Shadow\be_bypass\test\frida_capture2.log"
JS_PATH = r"C:\Users\Shadow\be_bypass\test\frida_hooks_v2.js"


def main():
    js = open(JS_PATH, encoding="utf-8").read()
    device = frida.get_local_device()
    pid = device.spawn(ARGS)
    print(f"spawned pid={pid}", flush=True)
    session = device.attach(pid)
    script = session.create_script(js)
    out_f = open(OUT, "w", encoding="utf-8")

    def on_message(message, data):
        if message.get("type") == "error":
            print("JS ERROR:", message.get("stack") or message.get("description"), flush=True)
        else:
            payload = message.get("payload", "")
            print(payload, flush=True)
            out_f.write(payload + "\n")
            out_f.flush()

    script.on("message", on_message)
    script.load()
    device.resume(pid)

    # also try to catch BEService.exe when it appears
    be_session = None
    be_script = None

    def try_attach_beservice():
        nonlocal be_session, be_script
        for p in device.enumerate_processes():
            if p.name.lower().startswith("beservice"):
                try:
                    be_session = device.attach(p.pid)
                    be_script = be_session.create_script(js)
                    be_script.on("message", on_message)
                    be_script.load()
                    print(f"attached to {p.name} pid={p.pid}", flush=True)
                    return True
                except Exception as e:
                    print(f"attach BEService failed: {e}", flush=True)
        return False

    deadline = time.time() + 90
    attached = False
    while time.time() < deadline:
        if not attached:
            attached = try_attach_beservice()
        time.sleep(2)

    out_f.close()
    print("done")


if __name__ == "__main__":
    main()
