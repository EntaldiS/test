cmake_minimum_required(VERSION 3.16)
project(streamCiphers LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(PkgConfig REQUIRED)
pkg_check_modules(CRYPTOPP REQUIRED IMPORTED_TARGET libcrypto++)

# 1. Основной HLS-сервер (берет только main.cpp)
add_executable(streamCiphers main.cpp)
target_link_libraries(streamCiphers PRIVATE PkgConfig::CRYPTOPP ws2_32 pthread)
target_link_options(streamCiphers PRIVATE -Wl,--stack,8388608)
target_compile_options(streamCiphers PRIVATE -O3)

# 2. Модуль замеров (берет только benchmark.cpp)
add_executable(benchmark benchmark.cpp)
target_link_libraries(benchmark PRIVATE PkgConfig::CRYPTOPP)
target_compile_options(benchmark PRIVATE -O3)
