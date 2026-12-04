cmake_minimum_required(VERSION 3.14)
project(mpapsi LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(OpenMP REQUIRED)

if(NOT EXISTS "${CMAKE_SOURCE_DIR}/src/xxhash.h")
	message(STATUS "Downloading xxhash.h...")
	file(DOWNLOAD 
		https://raw.githubusercontent.com/Cyan4973/xxHash/v0.8.2/xxhash.h
		${CMAKE_SOURCE_DIR}/src/xxhash.h
		SHOW_PROGRESS
	)
endif()

include(FetchContent)
message(STATUS "Fetching the MCL library...")
FetchContent_Declare(
    mcl
    GIT_REPOSITORY https://github.com/herumi/mcl.git
    GIT_TAG v3.04
)
FetchContent_MakeAvailable(mcl)

file(GLOB ALL_CPP_SOURCES CONFIGURE_DEPENDS ${CMAKE_SOURCE_DIR}/src/*.cpp)
set(BASE_SOURCES ${ALL_CPP_SOURCES})
list(REMOVE_ITEM BASE_SOURCES
    ${CMAKE_SOURCE_DIR}/src/mpapsi_protocol_multiple_rounds.cpp
    ${CMAKE_SOURCE_DIR}/src/mpapsi_protocol_single_round.cpp
    ${CMAKE_SOURCE_DIR}/src/mpapsi_protocol_multiple_rounds_ring.cpp
    ${CMAKE_SOURCE_DIR}/src/mpapsi_protocol_single_round_ring.cpp
    ${CMAKE_SOURCE_DIR}/src/main.cpp
    ${CMAKE_SOURCE_DIR}/src/main_scaled.cpp
    ${CMAKE_SOURCE_DIR}/src/benchmarking.cpp
    ${CMAKE_SOURCE_DIR}/src/benchmarking_scaled.cpp
)

set(COMMON_SOURCES
    ${BASE_SOURCES}
    ${CMAKE_SOURCE_DIR}/src/benchmarking.cpp
    ${CMAKE_SOURCE_DIR}/src/main.cpp
)

set(SCALED_SOURCES
    ${BASE_SOURCES}
    ${CMAKE_SOURCE_DIR}/src/benchmarking_scaled.cpp
    ${CMAKE_SOURCE_DIR}/src/main_scaled.cpp
)

add_executable(mpapsi_multiple_rounds
    ${COMMON_SOURCES}
    ${CMAKE_SOURCE_DIR}/src/mpapsi_protocol_multiple_rounds.cpp
)

add_executable(mpapsi_single_round
    ${COMMON_SOURCES}
    ${CMAKE_SOURCE_DIR}/src/mpapsi_protocol_single_round.cpp
)

add_executable(mpapsi_multiple_rounds_ring
    ${COMMON_SOURCES}
    ${CMAKE_SOURCE_DIR}/src/mpapsi_protocol_multiple_rounds_ring.cpp
)

add_executable(mpapsi_single_round_ring
    ${COMMON_SOURCES}
    ${CMAKE_SOURCE_DIR}/src/mpapsi_protocol_single_round_ring.cpp
)

add_executable(mpapsi_multiple_rounds_scaled
    ${SCALED_SOURCES}
    ${CMAKE_SOURCE_DIR}/src/mpapsi_protocol_multiple_rounds.cpp
)

add_executable(mpapsi_single_round_scaled
    ${SCALED_SOURCES}
    ${CMAKE_SOURCE_DIR}/src/mpapsi_protocol_single_round.cpp
)

add_executable(mpapsi_multiple_rounds_ring_scaled
    ${SCALED_SOURCES}
    ${CMAKE_SOURCE_DIR}/src/mpapsi_protocol_multiple_rounds_ring.cpp
)

add_executable(mpapsi_single_round_ring_scaled
    ${SCALED_SOURCES}
    ${CMAKE_SOURCE_DIR}/src/mpapsi_protocol_single_round_ring.cpp
)

find_path(NTL_INCLUDE_DIR NTL/ZZ.h)
find_library(NTL_LIBRARY ntl)

if(NTL_INCLUDE_DIR AND NTL_LIBRARY)
	message(STATUS "Found NTL: ${NTL_LIBRARY}")
else()
	message(FATAL_ERROR "Could not find NTL.")
endif()

set(ALL_TARGETS 
    mpapsi_multiple_rounds 
    mpapsi_single_round 
    mpapsi_multiple_rounds_ring 
    mpapsi_single_round_ring
    mpapsi_multiple_rounds_scaled 
    mpapsi_single_round_scaled 
    mpapsi_multiple_rounds_ring_scaled 
    mpapsi_single_round_ring_scaled
)

foreach(target ${ALL_TARGETS})
    target_include_directories(${target} PRIVATE 
        ${CMAKE_SOURCE_DIR}/src
        ${NTL_INCLUDE_DIR} 
        ${CMAKE_BINARY_DIR}/_deps/mcl-src/include
    )

    target_link_libraries(${target} PRIVATE 
        ${NTL_LIBRARY} 
        mcl
        OpenMP::OpenMP_CXX
    )
endforeach()

target_compile_definitions(mpapsi_single_round PRIVATE MPAPSI_SINGLE_ROUND)
target_compile_definitions(mpapsi_multiple_rounds PRIVATE MPAPSI_MULTIPLE_ROUNDS)
target_compile_definitions(mpapsi_single_round_ring PRIVATE MPAPSI_SINGLE_ROUND_RING)
target_compile_definitions(mpapsi_multiple_rounds_ring PRIVATE MPAPSI_MULTIPLE_ROUNDS_RING)

target_compile_definitions(mpapsi_single_round_scaled PRIVATE MPAPSI_SINGLE_ROUND)
target_compile_definitions(mpapsi_multiple_rounds_scaled PRIVATE MPAPSI_MULTIPLE_ROUNDS)
target_compile_definitions(mpapsi_single_round_ring_scaled PRIVATE MPAPSI_SINGLE_ROUND_RING)
target_compile_definitions(mpapsi_multiple_rounds_ring_scaled PRIVATE MPAPSI_MULTIPLE_ROUNDS_RING)

install(TARGETS ${ALL_TARGETS} RUNTIME DESTINATION bin)
