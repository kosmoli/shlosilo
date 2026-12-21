#include <stddef.h>

#include "shlosilo.h"

_Static_assert(sizeof(struct WalletKiRecord) == 84, "WalletKiRecord size");
_Static_assert(sizeof(((struct WalletKiRecord *)0)->subaddress_major) == sizeof(uint32_t),
               "WalletKiRecord major width");
_Static_assert(sizeof(((struct WalletKiRecord *)0)->subaddress_minor) == sizeof(uint32_t),
               "WalletKiRecord minor width");
_Static_assert(offsetof(struct WalletKiRecord, subaddress_major) == 76,
               "WalletKiRecord major offset");
_Static_assert(offsetof(struct WalletKiRecord, subaddress_minor) == 80,
               "WalletKiRecord minor offset");

static struct WalletKiRecord positional_initializer = {
    7, {1}, {2}, {3}, 4, 5,
};

static struct WalletKiRecord designated_initializer = {
    .transfer_idx = 11,
    .wallet_fp = {6},
    .key_image = {7},
    .out_pub = {8},
    .subaddress_major = 9,
    .subaddress_minor = 10,
};

unsigned int wallet_ki_record_probe(void) {
    return positional_initializer.subaddress_major
        + positional_initializer.subaddress_minor
        + designated_initializer.subaddress_major
        + designated_initializer.subaddress_minor;
}
