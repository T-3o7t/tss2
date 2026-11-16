# tss2-attest — TPM の credential を Keystone の enclave に渡し、enclave の
# report を TPM の Quote に束縛する Attester(attestation_keystone)。
#
# build-keystone.sh が、このファイルと必要なソースを
# $KEYSTONE_DIR/examples/tss2-attest/ にコピーし、examples/CMakeLists.txt に
# add_subdirectory(tss2-attest) を足してからビルドする(Buildroot が examples
# ツリーをまるごとコピーしてビルドするため、シンボリックリンクでなくコピー)。
# 書き方は examples/quote_check_esys と riv-attester にならう。

set(eapp_bin tee-attest-eapp)
set(host_bin tss2-attester)
set(package_name "tss2-attest.ke")
set(package_script "./tss2-attester probe")
set(eyrie_plugins "none")
set(src "${CMAKE_CURRENT_LIST_DIR}")

# eapp: libc を使わない。SHA-256・HMAC は common/sha256.c
# --no-relax: eyrie は gp を設定しないので、リンカが静的変数への参照を
# gp 相対に置き換えると、enclave の中でページフォルトになる
add_executable(${eapp_bin} ${src}/eapp/tee_attest.c ${src}/common/sha256.c)
target_link_libraries(${eapp_bin} "-nostdlib -static -Wl,--no-relax"
  ${KEYSTONE_LIB_EAPP} ${KEYSTONE_LIB_EDGE})
# 自前の common/ を SDK より先に探す(SDK にも common.h がある)
target_include_directories(${eapp_bin}
  PUBLIC ${src}/common
  PUBLIC ${KEYSTONE_SDK_DIR}/include/app
  PUBLIC ${KEYSTONE_SDK_DIR}/include/edge)

# host: TPM を操作する attester 本体(C)と、enclave を起動する部分(C++)
add_executable(${host_bin}
  ${src}/attester/att_main.c ${src}/attester/attester.c
  ${src}/attester/tee_keystone.cpp
  ${src}/common/common.c ${src}/common/xfer.c ${src}/common/report.c
  ${src}/common/keycheck.c ${src}/common/sha256.c)
target_link_libraries(${host_bin}
  ${KEYSTONE_LIB_HOST} ${KEYSTONE_LIB_EDGE}
  tss2-tctildr tss2-esys tss2-rc tss2-mu)
set_target_properties(${host_bin}
  PROPERTIES CXX_STANDARD 11 CXX_STANDARD_REQUIRED YES CXX_EXTENSIONS NO)
target_include_directories(${host_bin}
  PUBLIC ${src}/common
  PUBLIC ${src}/attester
  PUBLIC ${KEYSTONE_SDK_DIR}/include/host
  PUBLIC ${KEYSTONE_SDK_DIR}/include/edge)

# eyrie runtime と .ke パッケージ
set(eyrie_files_to_copy .options_log eyrie-rt loader.bin)
add_eyrie_runtime(${eapp_bin}-eyrie
  ${eyrie_plugins}
  ${eyrie_files_to_copy})

add_keystone_package(${eapp_bin}-package
  ${package_name}
  ${package_script}
  ${eyrie_files_to_copy} ${eapp_bin} ${host_bin})

add_dependencies(${eapp_bin}-package ${eapp_bin}-eyrie)
add_dependencies(examples ${eapp_bin}-package)
