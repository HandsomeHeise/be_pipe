'use strict';

function dump(label, buf, n) {
  if (!buf || n <= 0) return;
  const max = Math.min(n, 128);
  const bytes = buf.readByteArray(max);
  const u8 = new Uint8Array(bytes);
  let hex = '';
  let ascii = '';
  for (let i = 0; i < max; i++) {
    hex += u8[i].toString(16).padStart(2, '0') + ' ';
    ascii += (u8[i] >= 32 && u8[i] < 127) ? String.fromCharCode(u8[i]) : '.';
  }
  console.log(label + ' n=' + n);
  console.log('  HEX   ' + hex);
  console.log('  ASCII ' + ascii);
}

function hookNtReadFile() {
  const ntdll = Process.getModuleByName('ntdll.dll');
  const NtReadFile = ntdll.getExportByName('NtReadFile');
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
      if (n > 0 && n <= 0x800) {
        console.log('READ h=' + this.handle + ' req=' + this.len);
        dump('', this.buf, n);
      }
    }
  });
}

function hookNtFsControlFile() {
  const ntdll = Process.getModuleByName('ntdll.dll');
  const NtFsControlFile = ntdll.getExportByName('NtFsControlFile');
  Interceptor.attach(NtFsControlFile, {
    onEnter(args) {
      this.handle = args[0];
      this.code = args[5].toInt32();
      this.inbuf = args[6];
      this.inlen = args[7].toInt32();
      this.outbuf = args[8];
      this.outlen = args[9].toInt32();
      this.iosb = args[4];
    },
    onLeave(ret) {
      if (ret.toInt32() !== 0) return;
      if (this.inbuf && this.inlen > 0 && this.inlen <= 0x800) {
        console.log('FSCTL h=' + this.handle + ' code=0x' + this.code.toString(16) + ' IN');
        dump('', this.inbuf, this.inlen);
      }
      if (this.outbuf && this.outlen > 0) {
        let n = 0;
        try { n = this.iosb.add(8).readU32(); } catch (e) {}
        if (n > 0 && n <= 0x800) {
          console.log('FSCTL h=' + this.handle + ' code=0x' + this.code.toString(16) + ' OUT');
          dump('', this.outbuf, n);
        }
      }
    }
  });
}

function hookKernel32() {
  const k32 = Process.getModuleByName('kernel32.dll');
  for (const name of ['ReadFile', 'ReadFileEx', 'PeekNamedPipe', 'TransactNamedPipe']) {
    const p = k32.getExportByName(name);
    if (!p) continue;
    Interceptor.attach(p, {
      onEnter(args) {
        this.name = name;
        this.handle = args[0];
        this.buf = args[1];
        this.len = args[2].toInt32();
      },
      onLeave(ret) {
        if (ret.toInt32() === 0 || !this.buf || this.len <= 0) return;
        if (this.len <= 0x800) {
          console.log('K32 ' + this.name + ' h=' + this.handle + ' req=' + this.len);
          dump('', this.buf, this.len);
        }
      }
    });
  }
}

hookNtReadFile();
hookNtFsControlFile();
hookKernel32();
console.log('hooks v2 installed');
