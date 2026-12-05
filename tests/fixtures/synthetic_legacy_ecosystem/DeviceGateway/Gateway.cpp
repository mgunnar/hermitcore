#include "../CommonCore/CommonCore.h"
#include <boost/filesystem.hpp>
#include "missing_vendor_sdk.h"
#ifdef _M_IX86
#include "x86_fastpath_missing.h"
#endif
#define COMPUTED_HDR "dynamic.h"
#include COMPUTED_HDR
unsigned long CaptureContextId(void* pDeviceHandle) {
    DWORD id32 = reinterpret_cast<DWORD>(pDeviceHandle);
    printf("Packet size=%u\n", sizeof(pDeviceHandle));
    HMODULE hMod = LoadLibraryA("Dongle32Only.dll");
    __asm { pause }
    return id32;
}
