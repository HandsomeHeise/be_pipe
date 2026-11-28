#!/usr/bin/env python3
"""Capture BEService (64-bit) pipe traffic + launcher, elevated run."""
import frida
import subprocess
import time
import sys

EXE = r"D:\GTA5\Grand Theft Auto V Enhanced\GTA5_Enhanced_BE.exe"
ARGS = [
    EXE,
    "-fromRGL",
    "-scDiscordClientId=1329870933695135785",
    "-rglLanguage=en-US",
    "-enableCrashpad",
    "-useNativeInputSupport",
]
OUT = r"C:\Users\Shadow\be_bypass\test\frida_capture3.log"
JS_PATH = r"C:\Users\Shadow\be_bypass\test\frida_hooks_v2.js"


def log_line(out_f, line):
    print(line, flush=True)
    out_f.write(line + "\n")
    out_f.flush()


def main():
    js = open(JS_PATH, encoding="utf-8").read()
    device = frida.get_local_device()
    out_f = open(OUT, "w", encoding="utf-8")

    def on_message(message, data):
        if message.get("type") == "error":
            log_line(out_f, "JS ERROR: " + (message.get("stack") or message.get("description")))
        else:
            log_line(out_f, message.get("payload", ""))

    # 1) start BEService alone first (it stays running), attach to it
    subprocess.run(["sc", "start", "BEService"], capture_output=True)
    time.sleep(3)
    be_session = None
    for p in device.enumerate_processes():
        if p.name.lower().startswith("beservice"):
            try:
                be_session = device.attach(p.pid)
                s = be_session.create_script(js)
                s.on("message", on_message)
                s.load()
                log_line(out_f, f"attached to {p.name} pid={p.pid}")
                break
            except Exception as e:
                log_line(out_f, f"attach BEService failed: {e}")
    if be_session is None:
        log_line(out_f, "could not attach to BEService - exiting")
        out_f.close()
        return

    # 2) spawn launcher under frida
    pid = device.spawn(ARGS)
    log_line(out_f, f"spawned launcher pid={pid}")
    session = device.attach(pid)
    script = session.create_script(js)
    script.on("message", on_message)
    script.load()
    device.resume(pid)

    time.sleep(90)
    out_f.close()
    log_line(open(OUT, "a", encoding="utf-8"), "done")


if __name__ == "__main__":
    main()
