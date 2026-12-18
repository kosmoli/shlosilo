/*
 * shlosilo L3 simulator skeleton — plain C host program (P6.1c)
 *
 * Simulates the full signing flow (no SDL/GUI; QR in/out is swapped in when
 * the screen layer lands in P6.1d):
 *   1. create_account: dice rolls → mnemonic (P1-04: the seed no longer crosses the FFI)
 *   2. export_readonly: mnemonic → ur:crypto-hdkey (read-only credential)
 *   3. sign: fixed CompactSeedQR KeySession + eth-sign-request UR → signature
 *
 * Links: target/release/libshlosilo.a (3.37 MB after strip)
 * Build: make -C simulator-l3, or compile directly with gcc (see the footer comment)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <limits.h>

#include "shlosilo.h"
/* Chain axis batch 2 (L5): the generated build identity - which chains this build
 * compiled and its BUILD_FINGERPRINT. `flux/host-sim/build.sh` puts the header next to
 * the ones it already passes (-I <forms build script OUT_DIR>), so the header this
 * translation unit compiled against and the library it links are provably one build. */
#include "shlosilo_build_identity.h"

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL(%d): %s\n", __LINE__, msg);                  \
            exit(1);                                                           \
        }                                                                      \
    } while (0)

/* Stringify a generated macro for the failure messages below (the identity macros
 * expand to numbers; printing which number disagreed is the whole diagnosis). */
#define SHLOSILO_STR_(x) #x
#define SHLOSILO_STR(x) SHLOSILO_STR_(x)

static void hexdump(const char *label, const uint8_t *buf, unsigned len) {
    printf("%s (%u bytes):\n  ", label, len);
    for (unsigned i = 0; i < len; i++) {
        printf("%02x", buf[i]);
        if ((i + 1) % 64 == 0)
            printf("\n  ");
    }
    printf("\n");
}

#define HOST_WS_ALIGN 8u
#define ERR_HOST_ALLOCATION -100

/* The handle ABI requires zero-initialized, 8-byte-aligned storage. Keep the
 * original allocation separately because the aligned pointer may be interior. */
static void *alloc_zeroed_aligned(size_t len, void **raw) {
    if (len == 0 || len > SIZE_MAX - (HOST_WS_ALIGN - 1u)) {
        return NULL;
    }
    uint8_t *base = calloc(1, len + HOST_WS_ALIGN - 1u);
    if (base == NULL) {
        return NULL;
    }
    *raw = base;
    uintptr_t aligned = ((uintptr_t)base + HOST_WS_ALIGN - 1u) &
                        ~(uintptr_t)(HOST_WS_ALIGN - 1u);
    return (void *)aligned;
}

/* Deterministic ETH fixture: decode -> real QR KeySession -> review ->
 * requirement -> prepare(NULL entropy) -> sign. Request/session/workspaces stay
 * live until the attempt is closed; every allocated buffer is released here. */
static int sign_eth_uri(const char *uri) {
    void *payload_raw = NULL;
    void *review_lines_raw = NULL;
    void *signed_out_raw = NULL;
    void *keysource_raw = NULL;
    void *review_raw = NULL;
    void *attempt_raw = NULL;
    void *sign_raw = NULL;
    uint8_t *payload = NULL;
    uint8_t *review_lines = NULL;
    uint8_t *signed_out = NULL;
    uint8_t *keysource_ws = NULL;
    uint8_t *review_ws = NULL;
    uint8_t *attempt_ws = NULL;
    uint8_t *sign_ws = NULL;
    const KeySession *session = NULL;
    ShlosiloReviewedRequest *review = NULL;
    ShlosiloPreparedAttempt *attempt = NULL;
    ShlosiloSigningRequestContext context;
    uint8_t type_name[65] = {0};
    uint8_t entropy[16];
    uint8_t session_id[32] = {0};
    unsigned payload_len = 0;
    unsigned actual = 0;
    unsigned review_used = 0;
    unsigned review_count = 0;
    unsigned review_flags = 0;
    unsigned review_in_out = 0;
    uint64_t review_break_mask = 0;
    unsigned keysource_ws_len;
    unsigned review_ws_len;
    unsigned attempt_ws_len;
    unsigned sign_ws_len;
    unsigned review_lines_cap;
    unsigned sign_output_cap;
    size_t uri_len;
    size_t payload_cap;
    int requirement;
    int rc = ERR_HOST_ALLOCATION;

    memset(entropy, 0x11, sizeof(entropy));

    review_lines_cap = shlosilo_review_lines_cap_ffi();
    sign_output_cap = shlosilo_sign_output_cap_ffi();
    if (review_lines_cap == 0 || sign_output_cap == 0) {
        rc = ERR_HANDLE_INVALID;
        goto cleanup;
    }
    uri_len = strlen(uri);
    if (uri_len == SIZE_MAX || uri_len + 1u > UINT_MAX) {
        rc = ERR_HOST_ALLOCATION;
        goto cleanup;
    }
    /* Bytewords decoding cannot expand beyond the URI text; retain one extra
     * byte so the caller-owned decode buffer also has a terminator slot. */
    payload_cap = uri_len + 1u;

    payload = alloc_zeroed_aligned(payload_cap, &payload_raw);
    if (payload == NULL) {
        goto cleanup;
    }
    rc = shlosilo_ur_decode_uri_ffi(uri, type_name, sizeof(type_name),
                                    payload, (unsigned)payload_cap,
                                    &payload_len);
    if (rc != 0) {
        goto cleanup;
    }

    keysource_ws_len = shlosilo_keysource_qr_ws_len();
    review_ws_len = shlosilo_review_handle_ws_len((const char *)type_name);
    attempt_ws_len = shlosilo_attempt_ws_len();
    sign_ws_len = shlosilo_sign_ws_len();
    if (keysource_ws_len == 0 || review_ws_len == 0 ||
        attempt_ws_len == 0 || sign_ws_len == 0) {
        rc = ERR_HANDLE_INVALID;
        goto cleanup;
    }

    rc = ERR_HOST_ALLOCATION;
    keysource_ws = alloc_zeroed_aligned(keysource_ws_len, &keysource_raw);
    review_ws = alloc_zeroed_aligned(review_ws_len, &review_raw);
    attempt_ws = alloc_zeroed_aligned(attempt_ws_len, &attempt_raw);
    sign_ws = alloc_zeroed_aligned(sign_ws_len, &sign_raw);
    review_lines = alloc_zeroed_aligned(review_lines_cap, &review_lines_raw);
    signed_out = alloc_zeroed_aligned(sign_output_cap, &signed_out_raw);
    if (keysource_ws == NULL || review_ws == NULL || attempt_ws == NULL ||
        sign_ws == NULL || review_lines == NULL || signed_out == NULL) {
        goto cleanup;
    }

    rc = shlosilo_keysource_qr_open_ffi(keysource_ws, keysource_ws_len,
                                        entropy, (unsigned)sizeof(entropy),
                                        &session);
    if (rc != 0) {
        goto cleanup;
    }

    context.type_tag = type_name;
    context.type_tag_len = (unsigned)strlen((const char *)type_name);
    context.network_fallback = 0; /* ETH payload chain id is authoritative. */
    context.tail_view = TAIL_VIEW_NOT_APPLICABLE;
    context.key_source_id = KEY_SOURCE_SESSION;
    context.account_id = NULL;

    rc = shlosilo_review_open_ffi(
        session, payload, payload_len, &context, session_id, 0,
        review_ws, review_ws_len, review_lines, review_lines_cap,
        &review_used, &review_count, &review_flags, &review_in_out,
        &review_break_mask, &review);
    if (rc != 0) {
        goto cleanup;
    }

    requirement = shlosilo_review_entropy_requirement_ffi(review);
    if (requirement < 0) {
        rc = requirement;
        goto cleanup;
    }
    if (requirement != 0) {
        rc = ERR_ENTROPY_REQUIREMENT;
        goto cleanup;
    }

    rc = shlosilo_attempt_prepare_ffi(review, NULL, attempt_ws,
                                      attempt_ws_len, &attempt);
    if (rc != 0) {
        goto cleanup;
    }
    /* Successful prepare consumed the review capability. */
    review = NULL;

    rc = shlosilo_sign_prepared_ffi(
        attempt, NULL, 0, signed_out, sign_output_cap,
        &actual, sign_ws, sign_ws_len, NULL, 0);
    if (rc == 0) {
        hexdump("eth-signature container", signed_out, actual);
    }

cleanup:
    if (attempt != NULL) {
        (void)shlosilo_attempt_close_ffi(&attempt);
    }
    if (review != NULL) {
        (void)shlosilo_review_close_ffi(&review);
    }
    if (keysource_ws != NULL) {
        (void)shlosilo_keysource_qr_close_ffi(keysource_ws);
    }
    memset(entropy, 0, sizeof(entropy));
    free(sign_raw);
    free(attempt_raw);
    free(review_raw);
    free(keysource_raw);
    free(signed_out_raw);
    free(review_lines_raw);
    free(payload_raw);
    return rc;
}

/* ── Test fixture: build a minimal P2WPKH PSBT and wrap it as crypto-psbt CBOR ── */

static void cbor_head(uint8_t **p, uint8_t major, uint64_t arg) {
    (void)0; /* out_cap is guaranteed by the caller */
    uint8_t m = major << 5;
    if (arg <= 23) {
        *(*p)++ = m | (uint8_t)arg;
    } else if (arg <= 0xff) {
        *(*p)++ = m | 24;
        *(*p)++ = (uint8_t)arg;
    } else {
        *(*p)++ = m | 25;
        (*p)[0] = (uint8_t)(arg >> 8);
        (*p)[1] = (uint8_t)arg;
        *p += 2;
    }
}

/* Build the crypto-psbt UR payload: type_tag(0x00=CryptoPsbt) || CBOR bytes(PSBT) */
static int build_crypto_psbt_payload(const uint8_t *psbt, size_t psbt_len,
                                     uint8_t *out, size_t out_cap) {
    (void)out_cap;
    uint8_t *p = out;
    *p++ = 0x00; /* UrTypeTag::CryptoPsbt */
    cbor_head(&p, 2, psbt_len);
    memcpy(p, psbt, psbt_len);
    p += psbt_len;
    return (int)(p - out);
}

/* Minimal P2WPKH PSBT (isomorphic to business::sign::tests::sign_btc_psbt_end_to_end) */
static size_t build_test_psbt(const uint8_t compressed_pk[33],
                              const uint8_t pk_hash[20],
                              uint8_t *out, size_t out_cap) {
    (void)out_cap;
    size_t o = 0;
    /* magic */
    memcpy(out + o, "\x70\x73\x62\x74\xff", 5);
    o += 5;

    /* global map: key=[0x00] value=unsigned_tx */
    /* unsigned tx: version=2, 1 in, 1 out, locktime=0 */
    uint8_t tx[128];
    size_t t = 0;
    tx[t++] = 2; tx[t++] = 0; tx[t++] = 0; tx[t++] = 0;      /* version LE */
    tx[t++] = 1;                                             /* n_in */
    memset(tx + t, 0xAB, 32); t += 32;                       /* txid */
    tx[t++] = 0; tx[t++] = 0; tx[t++] = 0; tx[t++] = 0;      /* vout */
    tx[t++] = 0;                                             /* scriptSig len */
    tx[t++] = 0xff; tx[t++] = 0xff; tx[t++] = 0xff; tx[t++] = 0xff; /* seq */
    tx[t++] = 1;                                             /* n_out */
    uint8_t spk[22] = {0x00, 0x14};
    memcpy(spk + 2, pk_hash, 20);
    uint64_t val = 90000;
    memcpy(tx + t, &val, 8); t += 8;
    tx[t++] = 22;
    memcpy(tx + t, spk, 22); t += 22;
    tx[t++] = 0; tx[t++] = 0; tx[t++] = 0; tx[t++] = 0;      /* locktime */

    out[o++] = 1;                                            /* global keylen */
    out[o++] = 0x00;                                         /* UNSIGNED_TX */
    out[o++] = (uint8_t)t;                                   /* value len (<128) */
    memcpy(out + o, tx, t); o += t;
    out[o++] = 0x00;                                         /* global sep */

    /* input map: WITNESS_UTXO + BIP32_DERIVATION */
    uint8_t wu[64];
    size_t w = 0;
    uint64_t amt = 100000;
    memcpy(wu + w, &amt, 8); w += 8;
    wu[w++] = 22;
    memcpy(wu + w, spk, 22); w += 22;

    out[o++] = 1; out[o++] = 0x02;                           /* WITNESS_UTXO kv */
    out[o++] = (uint8_t)w;
    memcpy(out + o, wu, w); o += w;

    out[o++] = 34;                                           /* BIP32_DERIVATION key len */
    out[o++] = 0x07;
    memcpy(out + o, compressed_pk, 33); o += 33;
    out[o++] = 25;                                           /* value len: fp4+depth1+child20 */
    memset(out + o, 0, 4); o += 4;                           /* fingerprint */
    out[o++] = 5;                                            /* depth */
    for (int i = 0; i < 5; i++) {
        uint32_t child = (i < 3) ? (0x80000000u | ((i == 0) ? 44 : 0)) : 0;
        out[o++] = (uint8_t)(child >> 24);
        out[o++] = (uint8_t)(child >> 16);
        out[o++] = (uint8_t)(child >> 8);
        out[o++] = (uint8_t)child;
    }
    out[o++] = 0x00;                                         /* input sep */

    out[o++] = 0x00;                                         /* output map (empty) + sep */
    return o;
}

int main(void) {
    printf("=== shlosilo L3 simulator skeleton ===\n");
    printf("version: %s\n", (const char *)shlosilo_version());

    /* ABI compatibility check */
    CHECK(shlosilo_cabi_check(SHLOSILO_CABI_VERSION_MAJOR,
                              SHLOSILO_CABI_VERSION_MINOR,
                              SHLOSILO_CABI_VERSION_PATCH) == 0,
          "cabi check");

    /* ── Chain axis (L5): the header and the library must be ONE build ──
     * Two independent comparisons, because they answer two different questions:
     *   chain mask  — "the chains I compiled against" == "the chains inside the library"
     *                 (the failure that is otherwise silent: a superset library answers
     *                  every declared call while carrying parsers nobody declared);
     *   fingerprint — every other input (limits content, target, HEAD, Cargo.lock, rustc,
     *                 role) agreed when both sides were built.
     * A stale header copy, a rebuilt library with an old include, or a second build in
     * the same tree all land here instead of on a device. */
    unsigned mask = shlosilo_build_chain_mask_ffi();
    CHECK(mask == (unsigned)SHLOSILO_BUILD_CHAIN_MASK,
          "chain mask mismatch: header " SHLOSILO_STR(SHLOSILO_BUILD_CHAIN_MASK)
          " vs library");
    CHECK(shlosilo_build_fingerprint_ffi() == (uint64_t)SHLOSILO_BUILD_FINGERPRINT,
          "BUILD_FINGERPRINT mismatch: header " SHLOSILO_STR(SHLOSILO_BUILD_FINGERPRINT)
          " vs library");
    printf("build identity: chains=%s mask=%u fingerprint=%016llx (header == library)\n",
           SHLOSILO_BUILD_CHAINS, mask,
           (unsigned long long)shlosilo_build_fingerprint_ffi());

    /* ── Step 1: create_account (P1-04: mnemonic only, no seed) ── */
    /* P0-01: 12 words need minimum_rolls(6,128)=64 d6 rolls */
    uint8_t rolls[64];
    for (int i = 0; i < 64; i++) rolls[i] = (uint8_t)(i % 6) + 1;
    uint8_t mnemonic_buf[24] = {0};
    int rc = shlosilo_create_account_ffi(12, 6, rolls, sizeof(rolls), NULL, 0,
                                         mnemonic_buf, sizeof(mnemonic_buf));
    CHECK(rc == 0, "create_account");
    uint16_t idx0 = (uint16_t)(mnemonic_buf[0] | (mnemonic_buf[1] << 8));
    printf("create_account ok: word0 index=%u (seed not exported — P1-04)\n",
           idx0);

    /* ── Step 2: export_readonly (crypto-hdkey) ── */
    uint32_t path_elems[5] = {44 | 0x80000000u, 0 | 0x80000000u,
                              0 | 0x80000000u, 0, 0};
    uint8_t export_buf[2048];
    unsigned export_len = 0;
    /* P1-04: mnemonic indices go straight in (the library rebuilds the seed on the spot) */
    uint16_t indices[12];
    for (int i = 0; i < 12; i++) {
        indices[i] = (uint16_t)(mnemonic_buf[i * 2] | (mnemonic_buf[i * 2 + 1] << 8));
    }
    rc = shlosilo_export_readonly_ffi(indices, 12, NULL, 0, 0 /* mainnet */,
                                      path_elems, 5, 0 /* CryptoHdKey */,
                                      export_buf, sizeof(export_buf), &export_len);
    CHECK(rc == 0, "export_readonly");
    printf("export_readonly ok: %.*s\n", (int)export_len, export_buf);

    /* ── Step 3: build the PSBT fixture ── */
    /* The pubkey comes from the hdkey exported by the library (P1-04: the L3
       side has no seed available, and does not need one). To keep the C side
       independent of the Rust test code, use the pubkey of a fixed test key:
       the compressed pubkey of sk = 0x0101...01 (same origin as the keystone
       cross-validation vectors). */
    static const uint8_t test_compressed_pk[33] = {
        0x03, 0x1b, 0x84, 0xc5, 0x56, 0x7b, 0x12, 0x64, 0xa0, 0xa9,
        0x9a, 0x78, 0xe7, 0xf8, 0xd9, 0xc6, 0xd4, 0xdf, 0x3e, 0x0e,
        0xc8, 0x66, 0x0f, 0x2f, 0xce, 0x56, 0x27, 0xdd, 0xd4, 0x51,
        0xaf, 0x7f, 0x42
    }; /* placeholder: sign() derives the real value internally by matching the BIP32_DERIVATION pubkey */
    static const uint8_t test_pk_hash[20] = {
        0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42,
        0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42
    };

    uint8_t psbt[512];
    size_t psbt_len = build_test_psbt(test_compressed_pk, test_pk_hash,
                                      psbt, sizeof(psbt));
    uint8_t payload[1024];
    (void)build_crypto_psbt_payload(psbt, psbt_len, payload, sizeof(payload));

    /* ── Step 4: sign via the handle chain (P6.1d: L3 feeds the UR string directly) ── */
    /* Z5.2b: decompressed generator table storage (BP+), static lifetime. */
    {
        static uint8_t gen_g[163840 + 64] __attribute__((aligned(8)));
        static uint8_t gen_h[163840 + 64] __attribute__((aligned(8)));
        static uint8_t gen_blob[262144 + 64];
        uint32_t g_sz = sizeof(gen_g), h_sz = sizeof(gen_h), b_sz = sizeof(gen_blob);
        int32_t grc = shlosilo_gencache_provide_table(
            1, gen_g, &g_sz, gen_h, &h_sz, gen_blob, &b_sz);
        if (grc != 0) {
            fprintf(stderr, "gen table provide rc=%d\n", (int)grc);
        }
    }

    /* Feeding the crypto-hdkey UR from export_readonly would be rejected as
       Unknown — so use a crypto-psbt UR pre-generated on the Python/Rust side
       (fixture) to exercise the L3 shape. The fixture is produced by the tests:
       see docs. This exercises both the decode-failure and the success path. */

    /* 4a. non-UR input → decode error before any session/review is opened. */
    const char *bad_uri = "not-a-ur";
    uint8_t bad_type[65] = {0};
    uint8_t bad_payload[1] = {0};
    unsigned bad_len = 0;
    rc = shlosilo_ur_decode_uri_ffi(bad_uri, bad_type, sizeof(bad_type),
                                    bad_payload, sizeof(bad_payload), &bad_len);
    CHECK(rc != 0, "bad URI accepted");
    printf("ur_decode(bad) rc=%d (expected != 0)\n", rc);

    /* 4b. Real UR: the sim can build the payload internally but cannot run
       bytewords encoding on the C side, so use a fixed test vector (a
       single-part eth-sign-request UR produced by the Rust tests). The sign
       step uses the approved fixed CompactSeedQR session, not the mnemonic
       exported above; the simulator only hexdumps the resulting signature. */
    const char *fixture_uri =
        "ur:eth-sign-request/oxadtpdagdndcawmgtfrkigrpmndutdnbtkgfssbjnaohddmaowpadlalrfrnysgaelrktecmwaelfgmaymwcpcpcpcpcpcpcpcpcpcpcpcpcpcpcpcpcpcpcpcplfaxvdlartlalalaaxaaaaadylgymome";
    rc = sign_eth_uri(fixture_uri);
    CHECK(rc == 0, "prepared ETH sign");

    /* P6.4 v2-security §5: wipe sensitive C L3 buffers after use */
    memset(mnemonic_buf, 0, sizeof(mnemonic_buf));
    memset(indices, 0, sizeof(indices));

    printf("=== all steps completed ===\n");
    return 0;
}

/*
 * Build (prefer this directory's build.sh; it compiles the forms static library first):
 *   bash flux/host-sim/build.sh
 * Equivalent manual commands (from the repo root):
 *   cargo build --release --lib
 *   gcc -Wall -Wextra -o flux/host-sim/sim_l3 flux/host-sim/sim_l3.c \
 *       -I. -I <forms build-script OUT_DIR> -Ltarget/release -lshlosilo -lpthread -ldl -lm
 *
 * `-I <OUT_DIR>` is not optional: `shlosilo_build_identity.h` (the chain set this build
 * compiled + its BUILD_FINGERPRINT) is GENERATED by the core's build script into its
 * OUT_DIR, and the program asserts at startup that the header and the linked library
 * agree. build.sh points -I at build/build-identity/<target>/<profile>/ (build.rs writes it there).
 */
