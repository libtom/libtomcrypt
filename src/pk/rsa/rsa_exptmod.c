/* LibTomCrypt, modular cryptographic library -- Tom St Denis */
/* SPDX-License-Identifier: Unlicense */
#include "tomcrypt_private.h"

/**
  @file rsa_exptmod.c
  RSA PKCS exptmod, Tom St Denis
  Added RSA blinding --nmav
*/

#ifdef LTC_MRSA
static LTC_INLINE int s_rsa_blind(const rsa_key *key, void *m, void **prnd, void **prndi)
{
#ifdef LTC_RSA_BLINDING
   /* do blinding */
   int err;
   if (*prnd == NULL) {
      if ((err = ltc_mp_init_multi(prnd, prndi, NULL)) != CRYPT_OK){
         return err;
      }
      if ((err = ltc_mp_rand(*prnd, ltc_mp_get_digit_count(key->N))) != CRYPT_OK) {
             goto LBL_ERR;
      }

      /* rndi = 1/rnd mod N */
      if ((err = ltc_mp_invmod(*prnd, key->N, *prndi)) != CRYPT_OK) {
             goto LBL_ERR;
      }

      /* rnd = rnd^e */
      if ((err = ltc_mp_exptmod(*prnd, key->e, key->N, *prnd)) != CRYPT_OK) {
             goto LBL_ERR;
      }
   }

   /* tmp = tmp*rnd mod N */
   if ((err = ltc_mp_mulmod(m, *prnd, key->N, m)) != CRYPT_OK) {
          goto LBL_ERR;
   }
   return CRYPT_OK;
LBL_ERR:
   ltc_mp_cleanup_multi(prndi, prnd, NULL);
   return err;
#else
   LTC_UNUSED_PARAM(key);
   LTC_UNUSED_PARAM(m);
   LTC_UNUSED_PARAM(prnd);
   LTC_UNUSED_PARAM(prndi);
   return CRYPT_OK;
#endif
}

static LTC_INLINE int s_rsa_unblind(const rsa_key *key, void *m, void *rndi)
{
#ifdef LTC_RSA_BLINDING
   /* unblind */
   return ltc_mp_mulmod(m, rndi, key->N, m);
#else
   LTC_UNUSED_PARAM(key);
   LTC_UNUSED_PARAM(m);
   LTC_UNUSED_PARAM(rndi);
   return CRYPT_OK;
#endif
}

/**
   Compute an RSA modular exponentiation
   @param in         The input data to send into RSA
   @param inlen      The length of the input (octets)
   @param out        [out] The destination
   @param outlen     [in/out] The max size and resulting size of the output
   @param which      Which exponent to use, e.g. PK_PRIVATE or PK_PUBLIC
   @param key        The RSA key to use
   @return CRYPT_OK if successful
*/
int rsa_exptmod(const unsigned char *in,  unsigned long inlen,
                      unsigned char *out, unsigned long *outlen, int which,
                const rsa_key *key)
{
   void        *tmp, *tmpa, *tmpb, *m_copy = NULL;
   void        *rnd = NULL, *rndi = NULL; /* inverse of rnd */
   unsigned long x;
   int           err, has_crt_parameters;

   LTC_ARGCHK(in     != NULL);
   LTC_ARGCHK(out    != NULL);
   LTC_ARGCHK(outlen != NULL);
   LTC_ARGCHK(key    != NULL);

   /* is the key of the right type for the operation? */
   if (which == PK_PRIVATE && (key->type != PK_PRIVATE)) {
      return CRYPT_PK_NOT_PRIVATE;
   }

   /* must be a private or public operation */
   if (which != PK_PRIVATE && which != PK_PUBLIC) {
      return CRYPT_PK_INVALID_TYPE;
   }

   /* init and copy into tmp */
   if ((err = ltc_mp_init_multi(&tmp, &tmpa, &tmpb, NULL)) != CRYPT_OK)
        { return err; }
   if ((err = ltc_mp_read_unsigned_bin(tmp, in, (int)inlen)) != CRYPT_OK)
        { goto error; }


   /* sanity check on the input */
   if (ltc_mp_cmp(key->N, tmp) == LTC_MP_LT) {
      err = CRYPT_PK_INVALID_SIZE;
      goto error;
   }

   /* are we using the private exponent and is the key optimized? */
   if (which == PK_PRIVATE) {
#ifdef LTC_RSA_CRT_HARDENING
      if ((err = ltc_mp_init_copy(&m_copy, tmp)) != CRYPT_OK)                                           { goto error; }
#endif
      if ((err = s_rsa_blind(key, tmp, &rnd, &rndi)) != CRYPT_OK)                                       { goto error; }

      has_crt_parameters = (key->p != NULL) && (ltc_mp_get_digit_count(key->p) != 0) &&
                              (key->q != NULL) && (ltc_mp_get_digit_count(key->q) != 0) &&
                                 (key->dP != NULL) && (ltc_mp_get_digit_count(key->dP) != 0) &&
                                    (key->dQ != NULL) && (ltc_mp_get_digit_count(key->dQ) != 0) &&
                                       (key->qP != NULL) && (ltc_mp_get_digit_count(key->qP) != 0);

      if (!has_crt_parameters) {
         /*
          * In case CRT optimization parameters are not provided,
          * the private key is directly used to exptmod it
          */
         if ((err = ltc_mp_exptmod(tmp, key->d, key->N, tmp)) != CRYPT_OK)                              { goto error; }
      } else {
         /* tmpa = tmp^dP mod p */
         if ((err = ltc_mp_exptmod(tmp, key->dP, key->p, tmpa)) != CRYPT_OK)                            { goto error; }

         /* tmpb = tmp^dQ mod q */
         if ((err = ltc_mp_exptmod(tmp, key->dQ, key->q, tmpb)) != CRYPT_OK)                            { goto error; }

         /* tmp = (tmpa - tmpb) * qInv (mod p) */
         if ((err = ltc_mp_sub(tmpa, tmpb, tmp)) != CRYPT_OK)                                           { goto error; }
         if ((err = ltc_mp_mulmod(tmp, key->qP, key->p, tmp)) != CRYPT_OK)                              { goto error; }

         /* tmp = tmpb + q * tmp */
         if ((err = ltc_mp_mul(tmp, key->q, tmp)) != CRYPT_OK)                                          { goto error; }
         if ((err = ltc_mp_add(tmp, tmpb, tmp)) != CRYPT_OK)                                            { goto error; }

#ifdef LTC_RSA_CRT_HARDENING
         if ((err = ltc_mp_exptmod(tmp, key->e, key->N, tmpa)) != CRYPT_OK)                             { goto error; }
         if ((err = s_rsa_blind(key, m_copy, &rnd, &rndi)) != CRYPT_OK)                                  { goto error; }
         if (ltc_mp_cmp(tmpa, m_copy) != LTC_MP_EQ)                                  { err = CRYPT_ERROR; goto error; }
#endif
      }

      if ((err = s_rsa_unblind(key, tmp, rndi)) != CRYPT_OK) { goto error; }
   } else {
      /* exptmod it */
      if ((err = ltc_mp_exptmod(tmp, key->e, key->N, tmp)) != CRYPT_OK)                                 { goto error; }
   }

   /* read it back */
   x = (unsigned long)ltc_mp_unsigned_bin_size(key->N);
   if (x > *outlen) {
      *outlen = x;
      err = CRYPT_BUFFER_OVERFLOW;
      goto error;
   }

   /* this should never happen ... */
   if (ltc_mp_unsigned_bin_size(tmp) > ltc_mp_unsigned_bin_size(key->N)) {
      err = CRYPT_ERROR;
      goto error;
   }
   *outlen = x;

   /* convert it */
   zeromem(out, x);
   if ((err = ltc_mp_to_unsigned_bin(tmp, out+(x-ltc_mp_unsigned_bin_size(tmp)))) != CRYPT_OK)               { goto error; }

   /* clean up and return */
   err = CRYPT_OK;
error:
   if (m_copy) {
      ltc_mp_clear(m_copy);
   }
   ltc_mp_deinit_multi(tmpb, tmpa, tmp, rndi, rnd, NULL);
   return err;
}

#endif
