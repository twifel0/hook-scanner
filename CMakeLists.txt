cmake_minimum_required(VERSION 3.14)
project(hook-scanner LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(hook_scanner_lib STATIC
    src/scanner.cpp
    include/hook_scanner/scanner.hpp
)

target_include_directories(hook_scanner_lib PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)

target_link_libraries(hook_scanner_lib PUBLIC psapi)

# CLI Tool
add_executable(hook-scanner src/main.cpp)
target_link_libraries(hook-scanner PRIVATE hook_scanner_lib)

# Demo / Example
add_executable(hook_demo example/demo.cpp)
target_link_libraries(hook_demo PRIVATE hook_scanner_lib)
