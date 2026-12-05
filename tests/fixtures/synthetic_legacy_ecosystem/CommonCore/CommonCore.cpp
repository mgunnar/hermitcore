// Código legado compartilhado (Windows-1252 com acentuação)
#include "CommonCore.h"
#include "cycle_a.h"
#include <memory>
#include <algorithm>
#include <functional>
#pragma pack(push, 1)
struct LegacyPacket { void* pRawCtx; long timestamp32; };
#pragma pack(pop)
int ComputeCoreChecksum() throw() {
    std::auto_ptr<int> pVal(new int(7));
    stdext::hash_map<int, int> table;
    register int acc = *pVal;
    return acc;
}
