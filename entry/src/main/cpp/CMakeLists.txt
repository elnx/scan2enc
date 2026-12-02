cmake_minimum_required(VERSION 3.5.0)
project(ScanToEncFdTest)

set(NATIVERENDER_ROOT_PATH ${CMAKE_CURRENT_SOURCE_DIR})

include_directories(${NATIVERENDER_ROOT_PATH})

add_library(fdtest SHARED fdtest.cpp)
target_link_libraries(fdtest libace_napi.z.so libhilog_ndk.z.so)

# Loaded by the forked child through dlopen("libfdchild.so").
add_library(fdchild SHARED fdchild.cpp)
