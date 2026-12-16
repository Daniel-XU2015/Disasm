cmake_minimum_required(VERSION 3.20)
project(MiniDecompiler LANGUAGES C CXX)

add_definitions(-DZYDIS_STATIC_BUILD)
add_executable(decompiler ConsoleApplication1.cpp Zydis.c)
set_target_properties(decompiler PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
    C_STANDARD 11)
if(MSVC)
    target_compile_options(decompiler PRIVATE /W3 /permissive-)
endif()

# 每次构建后用 Disasm Signing Root 签名，避免未签名 PE 被 CFG/Defender 拦截。
# 更换证书时只改这里的 SHA1（须在 CurrentUser\My 中且带私钥）。
set(SIGN_CERT_SHA1 "BED824D8883639BA33C8E61907D2F50E63E9DA53")
find_program(SIGNTOOL_EXE signtool.exe HINTS
    "$ENV{WindowsSdkDir}bin/$ENV{WindowsTargetPlatformVersion}/x64"
    "C:/Program Files (x86)/Windows Kits/10/bin/10.0.26100.0/x64")
if(SIGNTOOL_EXE AND SIGN_CERT_SHA1)
    add_custom_command(TARGET decompiler POST_BUILD
        COMMAND "${SIGNTOOL_EXE}" sign /sha1 ${SIGN_CERT_SHA1} /fd SHA256 "$<TARGET_FILE:decompiler>"
        COMMENT "Signing decompiler.exe with local test certificate"
        VERBATIM)
endif()
