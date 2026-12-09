/* LibTomCrypt, modular cryptographic library -- Tom St Denis */
/* SPDX-License-Identifier: Unlicense */

#include  <tomcrypt_test.h>

#ifdef LTC_BASE16

int base16_test(void)
{
   unsigned char in[100], tmp[100];
   char out[201];
   unsigned char testin[] = { 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF };
   const char *testout[2] = {
      "0123456789abcdef",
      "0123456789ABCDEF",
   };
   const char *failing_decode = "test";
   unsigned long x, l1, l2;
   int idx;

   for (idx = 0; idx < 2; idx++) {
      for (x = 0; x < 100; x++) {
         ENSURE(yarrow_read(in, x, &yarrow_prng) == x);
         l1 = sizeof(out);
         DO(base16_encode(in, x, out, &l1, idx));
         l2 = sizeof(tmp);
         DO(base16_decode(out, l1, tmp, &l2));
         COMPARE_TESTVECTOR(tmp, l2, in, x, "random base16", idx * 100 + x);
      }
   }

   for (idx = 0; idx < 2; idx++) {
      l1 = sizeof(out);
      DO(base16_encode(testin, sizeof(testin), out, &l1, idx));
      COMPARE_TESTVECTOR(out, XSTRLEN(out), testout[idx], XSTRLEN(testout[idx]), "testout base16", idx);
      l2 = sizeof(tmp);
      DO(base16_decode(out, l1, tmp, &l2));
      COMPARE_TESTVECTOR(tmp, l2, testin, sizeof(testin), "testin base16", idx);
   }

   l1 = 4;
   l2 = sizeof(tmp);
   SHOULD_FAIL(base16_decode(failing_decode, l1, tmp, &l2));

   /* ':' to '@' and 'G' to '`' must not be decoded
    * https://github.com/libtom/libtomcrypt/pull/835
    */
   for (x = 0; x < 2; ++x) {
      for (idx = ':'; idx <= '@'; idx++) {
         out[x] = '0';
         out[(x + 1) & 0x1] = (char)idx;
         l2 = sizeof(tmp);
         SHOULD_FAIL(base16_decode(out, 2, tmp, &l2));
      }
      for (idx = 'G'; idx <= '`'; idx++) {
         out[x] = '0';
         out[(x + 1) & 0x1] = (char)idx;
         l2 = sizeof(tmp);
         SHOULD_FAIL(base16_decode(out, 2, tmp, &l2));
      }
   }

   return CRYPT_OK;
}

#endif
