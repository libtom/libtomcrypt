/* LibTomCrypt, modular cryptographic library -- Tom St Denis */
/* SPDX-License-Identifier: Unlicense */
#include "tomcrypt_private.h"

/**
   @file password_read.c
   Read a password into a `struct password`, Steffen Jaeckel
*/

/**
   Read a password
   @param pw   The password to fill in
   @param ctx  The password context
*/
int password_read(struct password *pw, const struct password_ctx *ctx)
{
   int err;
   if (!pw || !ctx || !ctx->callback)
      return CRYPT_PW_CTX_MISSING;
   if (ctx->callback(&(pw->pw), &(pw->l), ctx->userdata)) {
      return CRYPT_ERROR;
   }
   if (pw->l != 0) {
      err = CRYPT_OK;
   } else {
      err = CRYPT_INVALID_ARG;
      password_free(pw, ctx);
   }
   return err;
}
