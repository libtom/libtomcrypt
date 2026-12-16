#!/bin/bash

if [ "$#" != "5" ]; then
    echo "Usage is: ${0} \"build_options\" \"<prepend CFLAGS>\" \"<makefile>\" \"<append CFLAGS>\" <math library to link to>"
    echo "CC=gcc ${0} \"build_options\" \" \" \"makefile\" \"-DUSE_LTM -DLTM_DESC -I../libtommath\" ../libtommath/libtommath.a"
    exit -1
fi

# output version
bash .ci/printinfo.sh

set -e

options=(
-DLTC_EASY
-DLTC_NO_FILE
-DLTC_NO_TEST
-DLTC_FORTUNA_RESEED_RATELIMIT_STATIC
-DLTC_FORTUNA_USE_ENCRYPT_ONLY
-DLTC_MECC_FP
-DLTC_NO_TABLES
-DLTC_NO_FAST
-DLTC_NO_STRUCT_PADDING
-DLTC_NO_ASM
-DLTC_NO_DEPRECATED_APIS
-DLTC_NO_ECC_TIMING_RESISTANT
-DLTC_NO_RSA_BLINDING
-DLTC_PTHREAD
-DLTC_SMALL_CODE
-DLTC_SMALL_STACK
)

make clean V=0
make pre_gen
for opt in ${options[@]}; do
  echo "Build: $opt"
  [[ "$opt" = "-DLTC_NO_FILE" ]] && target="test small tv_gen" || target="all"
  CFLAGS="$2 $CFLAGS $4 $opt" EXTRALIBS="$5" make -j$(nproc) -f $3 AMALGAM=1 $target 1>>gcc_1.txt 2>>gcc_2.txt
  ./small
  make clean V=0
done

# we don't want LTC_EASY, LTC_NO_FILE, or LTC_NO_TEST when running the tests
unset 'options[0]'
unset 'options[1]'
unset 'options[2]'

echo "All: ${options[@]}"
CFLAGS="$2 $CFLAGS $4 ${options[@]}" EXTRALIBS="$5" make -j$(nproc) -f $3 AMALGAM=1 all 1>>gcc_1.txt 2>>gcc_2.txt
./test >test_std.txt 2>test_err.txt

exit 0
