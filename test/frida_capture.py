#!/usr/bin/env python3
"""Capture the BattleEye launcher <-> BEService pipe protocol (success path).

Spawns GTA5_Enhanced_BE.exe (32-bit) under Frida, hooks NtReadFile/NtWriteFile,
and logs all small pipe reads/writes with hex+ascii dumps.
"""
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
OUT = r"C:\Users\Shadow\be_bypass\test\frida_capture.log"

JS = r"""
'use strict';

function dump(label, buf, n) {
  if (!buf || n <= 0) return;
  const max = Math.min(n, 96);
  const bytes = buf.readByteArray(max);
  const hex = Array.from(new Uint8Array(bytes)).map(b => b.toString(16).padStart(2, '0')).join(' ');
  let ascii = '';
  for (let i = 0; i < max; i++) {
    const b = new Uint8Array(bytes)[i];
    ascii += (b >= 32 && b < 127) ? String.fromCharCode(b) : '.';
  }
  console.log(label + ' n=' + n + ' len=96max');
  console.log('  HEX   ' + hex);
  console.log('  ASCII ' + ascii);
}

const ntdll = Process.getModuleByName('ntdll.dll');
const NtReadFile = ntdll.getExportByName('NtReadFile');
const NtWriteFile = ntdll.getExportByName('NtWriteFile');

// 32-bit: args[0]=handle args[4]=iosb args[5]=buffer args[6]=length
Interceptor.attach(NtReadFile, {
  onEnter(args) {
    this.buf = args[5];
    this.len = args[6].toInt32();
    this.iosb = args[4];
    this.handle = args[0];
  },
  onLeave(ret) {
    if (ret.toInt32() !== 0 || !this.buf || this.len <= 0) return;
    let n = 0;
    try { n = this.iosb.add(8).readU32(); } catch (e) {}
    if (n > 0 && n <= 0x400) {
      console.log('READ h=' + this.handle + ' req=' + this.len);
      dump('', this.buf, n);
    }
  }
});

Interceptor.attach(NtWriteFile, {
  onEnter(args) {
    this.buf = args[5];
    this.len = args[6].toInt32();
    this.handle = args[0];
  },
  onLeave(ret) {
    if (ret.toInt32() !== 0 || !this.buf || this.len <= 0) return;
    if (this.len <= 0x400) {
      console.log('WRITE h=' + this.handle + ' req=' + this.len);
      dump('', this.buf, this.len);
    }
  }
});

console.log('hooks installed');
"""

def main():
    device = frida.get_local_device()
    pid = device.spawn(ARGS)
    print(f"spawned pid={pid}", flush=True)
    session = device.attach(pid)
    script = session.create_script(JS)
    out_f = open(OUT, "w", encoding="utf-8")

    def on_message(message, data):
        if message.get("type") == "send":
            pass
        elif message.get("type") == "error":
            print("JS ERROR:", message.get("stack") or message.get("description"), flush=True)
        else:
            payload = message.get("payload", "")
            print(payload, flush=True)
            out_f.write(payload + "\n")
            out_f.flush()

    script.on("message", on_message)
    script.load()
    device.resume(pid)

    try:
        time.sleep(75)
    finally:
        out_f.close()
        try:
            session.detach()
        except Exception:
            pass
        print("done")

if __name__ == "__main__":
    main()
