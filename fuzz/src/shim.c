/* What the fuzzers need of libdecaf and cannot link: inline functions, a static function,
 * and calls that need a type the public headers keep opaque. */

#include "field.h"
#include <decaf.h>
#include <decaf/ed448.h>
#include <stdlib.h>

/* The layouts that src/libdecaf.rs declares. */
typedef char shim_field_layout[sizeof(gf_s) == 64 && sizeof(word_t) == 8 ? 1 : -1];
typedef char shim_word_layout[sizeof(decaf_word_t) == 8 && sizeof(decaf_bool_t) == 8 ? 1 : -1];
typedef char shim_point_layout[sizeof(decaf_448_point_t) == 256 ? 1 : -1];
typedef char shim_scalar_layout[sizeof(decaf_448_scalar_t) == 56 ? 1 : -1];
typedef char shim_keypair_layout[sizeof(decaf_eddsa_448_keypair_t) == 114 ? 1 : -1];

void shim_gf_sqrn(gf_s *out, const gf_s *x, int n) { gf_sqrn(out, x, n); }
void shim_gf_add_nr(gf_s *out, const gf_s *a, const gf_s *b) { gf_add_nr(out, a, b); }
void shim_gf_sub_nr(gf_s *out, const gf_s *a, const gf_s *b) { gf_sub_nr(out, a, b); }
void shim_gf_subx_nr(gf_s *out, const gf_s *a, const gf_s *b, int amt) { gf_subx_nr(out, a, b, amt); }
void shim_gf_mulw(gf_s *out, const gf_s *a, int32_t w) { gf_mulw(out, a, w); }
void shim_gf_cond_sel(gf_s *out, const gf_s *y, const gf_s *z, mask_t is_z) { gf_cond_sel(out, y, z, is_z); }
void shim_gf_cond_neg(gf_s *x, mask_t neg) { gf_cond_neg(x, neg); }
void shim_gf_cond_swap(gf_s *x, gf_s *y, mask_t swap) { gf_cond_swap(x, y, swap); }
void shim_gf_mul_qnr(gf_s *out, const gf_s *x) { gf_mul_qnr(out, x); }
void shim_gf_div_qnr(gf_s *out, const gf_s *x) { gf_div_qnr(out, x); }
void shim_gf_weak_reduce(gf_s *x) { gf_weak_reduce(x); }

/* gf_invert of decaf.tmpl.c, which is static there, without its assertion. */
void shim_gf_invert(gf_s *y, const gf_s *x) {
    gf t1, t2;
    gf_sqr(t1, x);
    (void)gf_isr(t2, t1);
    gf_sqr(t1, t2);
    gf_mul(y, t1, x);
}

void shim_precomputed_scalarmul(
    decaf_448_point_t scaled,
    const decaf_448_point_t base,
    const decaf_448_scalar_t scalar
) {
    void *table = NULL;
    if (posix_memalign(&table, decaf_448_alignof_precomputed_s, decaf_448_sizeof_precomputed_s)) abort();
    decaf_448_precompute(table, base);
    decaf_448_precomputed_scalarmul(scaled, table, scalar);
    free(table);
}

void shim_ed448_keypair_sign_prehash(
    uint8_t signature[DECAF_EDDSA_448_SIGNATURE_BYTES],
    const decaf_eddsa_448_keypair_t keypair,
    const uint8_t *message,
    size_t message_len,
    const uint8_t *context,
    uint8_t context_len
) {
    decaf_ed448_prehash_ctx_t hash;
    decaf_ed448_prehash_init(hash);
    decaf_ed448_prehash_update(hash, message, message_len);
    decaf_ed448_keypair_sign_prehash(signature, keypair, hash, context, context_len);
    decaf_ed448_prehash_destroy(hash);
}

decaf_error_t shim_ed448_verify_prehash(
    const uint8_t signature[DECAF_EDDSA_448_SIGNATURE_BYTES],
    const uint8_t pubkey[DECAF_EDDSA_448_PUBLIC_BYTES],
    const uint8_t *message,
    size_t message_len,
    const uint8_t *context,
    uint8_t context_len
) {
    decaf_ed448_prehash_ctx_t hash;
    decaf_ed448_prehash_init(hash);
    decaf_ed448_prehash_update(hash, message, message_len);
    decaf_error_t ret = decaf_ed448_verify_prehash(signature, pubkey, hash, context, context_len);
    decaf_ed448_prehash_destroy(hash);
    return ret;
}
