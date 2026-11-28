cmake_minimum_required(VERSION 3.25.1 FATAL_ERROR)
set(PROJECT_NAME be_pipe)
set(CMAKE_CXX_STANDARD 17)

project(${PROJECT_NAME})

list(APPEND CMAKE_MODULE_PATH ${CMAKE_SOURCE_DIR}/cmake)

set(OUTPUT_DIR ${CMAKE_SOURCE_DIR}/bin)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${OUTPUT_DIR})
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${OUTPUT_DIR})
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${OUTPUT_DIR})

find_package(WDK REQUIRED)

include_directories(${CMAKE_SOURCE_DIR}/src/)
include_directories(${CMAKE_SOURCE_DIR}/../third_party/InfinityHookPro/InfinityHookPro)
include_directories(${CMAKE_SOURCE_DIR}/../third_party/InfinityHookPro/InfinityHookPro/hde)

file(GLOB_RECURSE SRC_FILES
  ${CMAKE_SOURCE_DIR}/src/*.cpp
  ${CMAKE_SOURCE_DIR}/../third_party/InfinityHookPro/InfinityHookPro/hook.cpp
  ${CMAKE_SOURCE_DIR}/../third_party/InfinityHookPro/InfinityHookPro/hde/*.cpp
)

wdk_add_driver(${PROJECT_NAME} NTDDI_VERSION 0x0A000000 ${SRC_FILES})
