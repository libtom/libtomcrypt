/* LibTomCrypt, modular cryptographic library -- Tom St Denis */
/* SPDX-License-Identifier: Unlicense */
#include "tomcrypt_private.h"

/**
  @file crypt_get_prng_descriptor.c
  Get a PRNG descriptor, Steffen Jaeckel
*/

extern const struct ltc_prng_descriptor yarrow_desc;
extern const struct ltc_prng_descriptor fortuna_desc;
extern const struct ltc_prng_descriptor rc4_desc;
extern const struct ltc_prng_descriptor chacha20_prng_desc;
extern const struct ltc_prng_descriptor sprng_desc;
extern const struct ltc_prng_descriptor sober128_desc;

const struct ltc_prng_descriptor *prng_descriptors[] = {
#ifdef LTC_YARROW
   &yarrow_desc,
#endif
#ifdef LTC_FORTUNA
   &fortuna_desc,
#endif
#ifdef LTC_RC4
   &rc4_desc,
#endif
#ifdef LTC_CHACHA20_PRNG
   &chacha20_prng_desc,
#endif
#ifdef LTC_SOBER128
   &sober128_desc,
#endif
#ifdef LTC_SPRNG
   &sprng_desc,
#endif
   NULL
};

/**
   Get a PRNG descriptor by name
   @param name   The name of the PRNG to look for
   @return A valid pointer if found, NULL if not present
*/
int get_prng_descriptor(const char *name, const struct ltc_prng_descriptor **prng_desc)
{
   size_t x;
   LTC_ARGCHK(name != NULL);
   for (x = 0; x < LTC_ARRAY_SIZE(prng_descriptors); x++) {
       if (prng_descriptors[x] && prng_descriptors[x]->name != NULL && XSTRCMP(prng_descriptors[x]->name, name) == 0) {
          if (prng_desc)
             *prng_desc = prng_descriptors[x];
          return CRYPT_OK;
       }
   }
   return CRYPT_INVALID_PRNG;
}
