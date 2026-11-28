/* BEClient_x64.dll no-op shim for GTA V Enhanced (GameID: paradiseenhanced).
 *
 * ABI recovered from the shipped, unpacked BEServer_x64.dll (same export
 * layout and code family as the packed BEClient_x64.dll):
 *
 *   GetVer()                     -> 0xDC (220)  [BEServer_x64.dll 0x18001a520]
 *   Init(int, char**, void**, PDWORD) -> status  [BEServer_x64.dll 0x18001a530]
 *
 * BEServer Init (same-family reference):
 *   param_1 : int      callback-table entry count (drives how many slots get filled)
 *   param_2 : char**   game data strings (game name etc.; index 3 read by BE)
 *   param_3 : void**   OUT: BE->game callback table (Init writes func pointers)
 *   param_4 : PDWORD   OUT
 *   returns : ulonglong status (0 on success)
 *
 * This shim reports success, fills the callback table with no-op stubs up to
 * the requested count (bounded), zeroes the out-DWORD, and does no
 * networking/scanning/reporting. DllMain returns TRUE.
 */
#include <windows.h>

static int __stdcall noop0(void) { return 0; }
static int __stdcall noop1(void *a) { (void)a; return 0; }
static int __stdcall noop2(void *a, void *b) { (void)a; (void)b; return 0; }
static int __stdcall noop3(void *a, void *b, void *c) { (void)a; (void)b; (void)c; return 0; }
static int __stdcall noop4(void *a, void *b, void *c, void *d) { (void)a; (void)b; (void)c; (void)d; return 0; }

#define BE_MAX_CALLBACKS 128

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    (void)hinstDLL; (void)fdwReason; (void)lpvReserved;
    return TRUE;
}

/* GetVer: real implementation returns the BE version, 0xDC in this build line. */
__declspec(dllexport) int __stdcall GetVer(void) {
    return 0xDC; /* 220 */
}

/* Init: fill callback table with no-op stubs, clear out-DWORD, report success. */
__declspec(dllexport) unsigned __int64 __stdcall Init(
    int count,
    const char **gameInfo,
    void **callbacks,
    DWORD *out) {
    if (callbacks) {
        int n = (count > 0) ? count : 0;
        if (n > BE_MAX_CALLBACKS) n = BE_MAX_CALLBACKS;
        for (int i = 0; i < n; i++) {
            callbacks[i] = (void *)(uintptr_t)noop4;
        }
    }
    (void)gameInfo;
    if (out) *out = 0;
    return 0; /* success */
}
