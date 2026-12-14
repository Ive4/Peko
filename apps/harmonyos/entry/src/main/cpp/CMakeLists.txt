cmake_minimum_required(VERSION 3.16)
project(peko_harmony LANGUAGES CXX)

set(PEKO_HARMONY_NATIVE_ARCHIVE "$ENV{PEKO_HARMONY_NATIVE_ARCHIVE}")
if(NOT IS_ABSOLUTE "${PEKO_HARMONY_NATIVE_ARCHIVE}" OR NOT EXISTS "${PEKO_HARMONY_NATIVE_ARCHIVE}")
  message(FATAL_ERROR "Build the HarmonyOS Rust archive and set PEKO_HARMONY_NATIVE_ARCHIVE to its absolute path")
endif()

add_library(peko_harmony_profile STATIC IMPORTED)
set_target_properties(peko_harmony_profile PROPERTIES IMPORTED_LOCATION "${PEKO_HARMONY_NATIVE_ARCHIVE}")

add_library(peko_harmony SHARED profile_bridge.cpp vpn_bridge.cpp)
target_compile_features(peko_harmony PRIVATE cxx_std_17)
target_compile_options(peko_harmony PRIVATE -fvisibility=hidden)
target_link_libraries(peko_harmony PRIVATE peko_harmony_profile libace_napi.z.so time_service_ndk dl m)
target_link_options(peko_harmony PRIVATE -Wl,--exclude-libs,ALL -Wl,--no-undefined)
