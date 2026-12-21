cmake_minimum_required(VERSION 3.15)

if(POLICY CMP0091)
    cmake_policy(SET CMP0091 NEW)
endif()

project(StarRailIndentRuntime LANGUAGES CXX)

if(NOT MSVC)
    message(FATAL_ERROR "StarRailIndentRuntime targets Windows x64 with MSVC")
endif()

add_library(StarRailIndentRuntime SHARED starrail_indent_runtime.cpp)

target_compile_features(StarRailIndentRuntime PRIVATE cxx_std_17)
target_compile_options(StarRailIndentRuntime PRIVATE /W4 /O2 /EHsc /D_CRT_SECURE_NO_WARNINGS)
target_link_libraries(StarRailIndentRuntime PRIVATE user32)

set_target_properties(StarRailIndentRuntime PROPERTIES
    OUTPUT_NAME "starrail_indent_runtime"
    PREFIX ""
    MSVC_RUNTIME_LIBRARY "MultiThreaded"
)
