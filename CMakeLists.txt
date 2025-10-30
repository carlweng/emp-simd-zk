cmake_minimum_required (VERSION 3.0)
project (batch-zk)
set(NAME "batch-zk")

find_path(CMAKE_FOLDER NAMES cmake/emp-tool-config.cmake)
include(${CMAKE_FOLDER}/cmake/emp-base.cmake)

find_package(emp-ot REQUIRED)
include_directories(${EMP-OT_INCLUDE_DIRS})

set(SEAL_DIR /usr/local/lib/cmake/SEAL-4.0)
include(${SEAL_DIR}/SEALTargets.cmake)
find_package(SEAL 4.0.0)
set(SEAL_INCLUDE_DIRS /usr/local/include/SEAL-4.0/)
include_directories(${SEAL_INCLUDE_DIRS})

option(ZK_BENCHMARK OFF)
if(ZK_BENCHMARK)
    add_definitions(-DZK_BENCHMARK)
endif()

set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -std=c++17 -w")
# set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -std=c++17")

# add_subdirectory(AHE)
# include_directories(AHE/src/)

# add_subdirectory(SEAL)
include_directories(SEAL/native/src)

set(sources
batch-zk/batch-zk.cpp
batch-zk/esimdzk.cpp
)
add_library(${NAME} ${sources})
target_link_libraries(${NAME} seal-4.0)


add_subdirectory(vole)
include_directories(vole)

ENABLE_TESTING()
ADD_SUBDIRECTORY(test)
