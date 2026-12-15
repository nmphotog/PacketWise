// Exposes the system resolver (libresolv) to Swift: res_ninit / res_getservers, for the DNS servers in use.
#include <resolv.h>

#include <stddef.h>
/// sizeof as the C compiler sees it, to check Swift allocates enough.
static inline size_t cresolv_state_size(void) { return sizeof(struct __res_state); }
