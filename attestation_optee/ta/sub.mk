# tee.h は ../build-optee.sh が common/ にコピーする
global-incdirs-y += include common
srcs-y += tee_attest_ta.c
