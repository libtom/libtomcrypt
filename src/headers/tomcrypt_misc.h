/* LibTomCrypt, modular cryptographic library -- Tom St Denis */
/* SPDX-License-Identifier: Unlicense */

/* ---- LTC_BASE64 Routines ---- */
#ifdef LTC_BASE64
int base64_encode(const unsigned char *in,  unsigned long inlen,
                                 char *out, unsigned long *outlen);

int base64_decode(const char *in,  unsigned long inlen,
                        unsigned char *out, unsigned long *outlen);
int base64_strict_decode(const char *in,  unsigned long inlen,
                        unsigned char *out, unsigned long *outlen);
int base64_sane_decode(const char *in,  unsigned long inlen,
                        unsigned char *out, unsigned long *outlen);
#endif

#ifdef LTC_BASE64_URL
int base64url_encode(const unsigned char *in,  unsigned long inlen,
                                    char *out, unsigned long *outlen);
int base64url_strict_encode(const unsigned char *in,  unsigned long inlen,
                                           char *out, unsigned long *outlen);

int base64url_decode(const char *in,  unsigned long inlen,
                        unsigned char *out, unsigned long *outlen);
int base64url_strict_decode(const char *in,  unsigned long inlen,
                        unsigned char *out, unsigned long *outlen);
int base64url_sane_decode(const char *in,  unsigned long inlen,
                        unsigned char *out, unsigned long *outlen);
#endif

/* ---- BASE32 Routines ---- */
#ifdef LTC_BASE32
typedef enum {
   BASE32_RFC4648   = 0,
   BASE32_BASE32HEX = 1,
   BASE32_ZBASE32   = 2,
   BASE32_CROCKFORD = 3
} base32_alphabet;
int base32_encode(const unsigned char *in,  unsigned long inlen,
                                 char *out, unsigned long *outlen,
                        base32_alphabet id);
int base32_decode(const          char *in,  unsigned long inlen,
                        unsigned char *out, unsigned long *outlen,
                        base32_alphabet id);
#endif

/* ---- BASE16 Routines ---- */
#ifdef LTC_BASE16
int base16_encode(const unsigned char *in,  unsigned long  inlen,
                                 char *out, unsigned long *outlen,
                        unsigned int   options);
int base16_decode(const          char *in,  unsigned long  inlen,
                        unsigned char *out, unsigned long *outlen);
#endif

/* ---- Argon2 password hashing function (RFC 9106) ---- */
#ifdef LTC_ARGON2
typedef enum argon2_type {
   ARGON2_D  = 0,
   ARGON2_I  = 1,
   ARGON2_ID = 2
} argon2_type;

int argon2_hash(const unsigned char *pwd,  unsigned long pwdlen,
                const unsigned char *salt, unsigned long saltlen,
                const unsigned char *secret, unsigned long secretlen,
                const unsigned char *ad, unsigned long adlen,
                unsigned int t_cost, unsigned int m_cost,
                unsigned int parallelism,
                argon2_type type,
                unsigned char *out, unsigned long outlen);
#endif /* LTC_ARGON2 */

/* ---- scrypt password-based KDF (RFC 7914) ---- */
#ifdef LTC_SCRYPT
int scrypt_pbkdf(const unsigned char *password, unsigned long password_len,
                 const unsigned char *salt,     unsigned long salt_len,
                 unsigned long N, unsigned long r, unsigned long p,
                 unsigned char *out, unsigned long outlen);
#endif /* LTC_SCRYPT */

#ifdef LTC_BCRYPT
int bcrypt_pbkdf_openbsd(const          void *secret, unsigned long secret_len,
                         const unsigned char *salt,   unsigned long salt_len,
                               unsigned int  rounds,            int hash_idx,
                               unsigned char *out,    unsigned long *outlen);
#endif

/* ===> LTC_HKDF -- RFC5869 HMAC-based Key Derivation Function <=== */
#ifdef LTC_HKDF

int hkdf_test(void);

int hkdf_extract(int hash_idx,
                 const unsigned char *salt, unsigned long saltlen,
                 const unsigned char *in,   unsigned long inlen,
                       unsigned char *out,  unsigned long *outlen);

int hkdf_expand(int hash_idx,
                const unsigned char *info, unsigned long infolen,
                const unsigned char *in,   unsigned long inlen,
                      unsigned char *out,  unsigned long outlen);

int hkdf(int hash_idx,
         const unsigned char *salt, unsigned long saltlen,
         const unsigned char *info, unsigned long infolen,
         const unsigned char *in,   unsigned long inlen,
               unsigned char *out,  unsigned long outlen);

#endif  /* LTC_HKDF */

/* ---- libsodium box-compatible helpers ---- */
#if defined(LTC_XSALSA20) && defined(LTC_POLY1305)
int ltc_secretbox_create(const unsigned char *msg,   unsigned long msglen,
                         const unsigned char *nonce, unsigned long noncelen,
                         const unsigned char *key,   unsigned long keylen,
                               unsigned char *out,   unsigned long *outlen);

int ltc_secretbox_open(const unsigned char *enc,   unsigned long enclen,
                       const unsigned char *nonce, unsigned long noncelen,
                       const unsigned char *key,   unsigned long keylen,
                             unsigned char *out,   unsigned long *outlen);
#endif

#if defined(LTC_XSALSA20) && defined(LTC_POLY1305) && defined(LTC_CURVE25519) && defined(LTC_BLAKE2B)
int ltc_cryptobox_create(const unsigned char *msg,   unsigned long msglen,
                         const unsigned char *nonce, unsigned long noncelen,
                         const unsigned char *pk,    unsigned long pklen,
                         const unsigned char *sk,    unsigned long sklen,
                               unsigned char *out,   unsigned long *outlen);

int ltc_cryptobox_create_ck(const unsigned char *msg,   unsigned long msglen,
                            const unsigned char *nonce, unsigned long noncelen,
                           const curve25519_key *pk,
                           const curve25519_key *sk,
                                  unsigned char *out,   unsigned long *outlen);

int ltc_cryptobox_open(const unsigned char *enc,   unsigned long enclen,
                       const unsigned char *nonce, unsigned long noncelen,
                       const unsigned char *pk,    unsigned long pklen,
                       const unsigned char *sk,    unsigned long sklen,
                             unsigned char *out,   unsigned long *outlen);

int ltc_cryptobox_open_ck(const unsigned char *enc,   unsigned long enclen,
                          const unsigned char *nonce, unsigned long noncelen,
                         const curve25519_key *pk,
                         const curve25519_key *sk,
                                unsigned char *out,   unsigned long *outlen);

int ltc_sealedbox_create(const unsigned char *msg,  unsigned long msglen,
                         const unsigned char *pk,   unsigned long pklen,
                                  prng_state *prng, int wprng,
                               unsigned char *out,  unsigned long *outlen);

int ltc_sealedbox_create_ck(const unsigned char *msg,  unsigned long msglen,
                           const curve25519_key *pk,
                                     prng_state *prng, int wprng,
                                  unsigned char *out,  unsigned long *outlen);

int ltc_sealedbox_open(const unsigned char *enc, unsigned long enclen,
                       const unsigned char *sk,  unsigned long sklen,
                             unsigned char *out, unsigned long *outlen);

int ltc_sealedbox_open_ck(const unsigned char *enc, unsigned long enclen,
                         const curve25519_key *sk,
                                unsigned char *out, unsigned long *outlen);
#endif

/* ---- MEM routines ---- */
int mem_neq(const void *a, const void *b, size_t len);
void zeromem(volatile void *out, size_t outlen);
void burn_stack(unsigned long len);

const char *error_to_string(int err);

extern const char *crypt_build_settings;

/* ---- HMM ---- */
int crypt_fsa(void *mp, ...) LTC_NULL_TERMINATED;

/* ---- Dynamic language support ---- */
int crypt_get_constant(const char* namein, int *valueout);
int crypt_list_all_constants(char *names_list, unsigned int *names_list_size);

int crypt_get_size(const char* namein, unsigned int *sizeout);
int crypt_list_all_sizes(char *names_list, unsigned int *names_list_size);

int crypt_mp_init(const char* mpi);

#ifdef LTC_ADLER32
typedef struct adler32_state_s
{
   unsigned short s[2];
} adler32_state;

void adler32_init(adler32_state *ctx);
void adler32_update(adler32_state *ctx, const unsigned char *input, unsigned long length);
void adler32_finish(const adler32_state *ctx, void *hash, unsigned long size);
int adler32_test(void);
#endif

#ifdef LTC_CRC32
typedef struct crc32_state_s
{
   ulong32 crc;
} crc32_state;

void crc32_init(crc32_state *ctx);
void crc32_update(crc32_state *ctx, const unsigned char *input, unsigned long length);
void crc32_finish(const crc32_state *ctx, void *hash, unsigned long size);
int crc32_test(void);
#endif


#ifdef LTC_PADDING

enum padding_type {
   LTC_PAD_PKCS7        = 0x0000U,
#ifdef LTC_RNG_GET_BYTES
   LTC_PAD_ISO_10126    = 0x1000U,
#endif
   LTC_PAD_ANSI_X923    = 0x2000U,
   LTC_PAD_SSH          = 0x3000U,
   /* The following padding modes don't contain the padding
    * length as last byte of the padding.
    */
   LTC_PAD_ONE_AND_ZERO = 0x8000U,
   LTC_PAD_ZERO         = 0x9000U,
   LTC_PAD_ZERO_ALWAYS  = 0xA000U,
};

int padding_pad(unsigned char *data, unsigned long length, unsigned long* padded_length, unsigned long mode);
int padding_depad(const unsigned char *data, unsigned long *length, unsigned long mode);
#endif  /* LTC_PADDING */

#ifdef LTC_PEM
/* Buffer-based API */
int pem_decode(const void *buf, unsigned long len, ltc_pka_key *k, const password_ctx *pw_ctx);
int pem_decode_pkcs(const void *buf, unsigned long len, ltc_pka_key *k, const password_ctx *pw_ctx);

#ifdef LTC_SSH
/**
   Callback function for each key in an `authorized_keys` file.

   This function takes ownership of the `k` parameter passed.
   `k` must be free'd by calling `pka_key_destroy(&k)`.

   @param k        Pointer to the PKA key.
   @param comment  Pointer to a string with the comment.
   @param ctx      The `ctx` pointer as passed to the read function.
*/
typedef int (*ssh_authorized_key_cb)(ltc_pka_key *k, const char *comment, void *ctx);

int pem_decode_openssh(const void *buf, unsigned long len, ltc_pka_key *k, const password_ctx *pw_ctx);
int ssh_read_authorized_keys(const void *buf, unsigned long len, ssh_authorized_key_cb cb, void *ctx);
#endif /* LTC_SSH */

/* FILE*-based API */
#ifndef LTC_NO_FILE
int pem_decode_filehandle(FILE *f, ltc_pka_key *k, const password_ctx *pw_ctx);
int pem_decode_pkcs_filehandle(FILE *f, ltc_pka_key *k, const password_ctx *pw_ctx);
#ifdef LTC_SSH
int pem_decode_openssh_filehandle(FILE *f, ltc_pka_key *k, const password_ctx *pw_ctx);
int ssh_read_authorized_keys_filehandle(FILE *f, ssh_authorized_key_cb cb, void *ctx);
#endif /* LTC_SSH */
#endif /* LTC_NO_FILE */

/* PEM encoding, RFC 7468 */
enum pem_encode_flags {
   /** Use PBES2 to encrypt a key */
   LTC_PEM_PBES2 = 0,
   /** Use `\r\n` as line separator */
   LTC_PEM_CRLF = 8,
};

/** Options of pem_encode_pkcs(), NULL means an unencrypted key and `\n` as line separator */
typedef struct {
   /** A combination of enum pem_encode_flags */
   unsigned int              flags;
   /** Encryption parameters */
   const struct {
      /** The password context when encrypting the key, NULL means an unencrypted key */
      const password_ctx     *pw_ctx;
      union {
         /** PBES2 parameters, NULL for the defaults */
         const pbes2_enc_params *pbes2;
      } alg;
   } params;
} pem_encode_opts;

int pem_encode_pkcs(      unsigned char *out, unsigned long *outlen,
                          int which, const ltc_pka_key *key,
                    const pem_encode_opts *opts,
                          prng_state *prng, int wprng);
#ifndef LTC_NO_FILE
int pem_encode_pkcs_filehandle(FILE *f, int which, const ltc_pka_key *key,
                               const pem_encode_opts *opts,
                               prng_state *prng, int wprng);
#endif /* LTC_NO_FILE */

#endif /* LTC_PEM */

#ifdef LTC_SSH
typedef enum ssh_data_type_ {
   LTC_SSHDATA_EOL,
   LTC_SSHDATA_BYTE,
   LTC_SSHDATA_BOOLEAN,
   LTC_SSHDATA_UINT32,
   LTC_SSHDATA_UINT64,
   LTC_SSHDATA_STRING,
   LTC_SSHDATA_MPINT,
   LTC_SSHDATA_NAMELIST,
} ssh_data_type;

/* VA list handy helpers with tuples of <type, data> */
int ssh_encode_sequence_multi(unsigned char *out, unsigned long *outlen, ...) LTC_NULL_TERMINATED;
int ssh_decode_sequence_multi(const unsigned char *in, unsigned long *inlen, ...) LTC_NULL_TERMINATED;
#endif /* LTC_SSH */

LTC_DEPRECATED(nothing. API will be internal)
int compare_testvector(const void* is, const unsigned long is_len, const void* should, const unsigned long should_len, const char* what, int which);
