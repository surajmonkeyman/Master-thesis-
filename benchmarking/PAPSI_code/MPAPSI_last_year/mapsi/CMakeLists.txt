cmake_minimum_required(VERSION 3.14)
project(mapsi LANGUAGES CXX)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  message(STATUS "Setting build type to 'Release' as none was specified.")
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Choose the type of build." FORCE)
endif()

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

find_path(NTL_INCLUDE_DIR NTL/ZZ.h)
find_library(NTL_LIBRARY ntl)

if(NTL_INCLUDE_DIR AND NTL_LIBRARY)
	message(STATUS "Found NTL: ${NTL_LIBRARY}")
else()
	message(FATAL_ERROR "Could not find NTL.")
endif()

set(BASE_SOURCES
	${CMAKE_SOURCE_DIR}/src/bloom_filter.cpp
	${CMAKE_SOURCE_DIR}/src/experiments.cpp
	${CMAKE_SOURCE_DIR}/src/generate_sets.cpp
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

add_executable(mapsi ${COMMON_SOURCES} ${CMAKE_SOURCE_DIR}/src/mapsi_protocol.cpp)
add_executable(mapsi_ring ${COMMON_SOURCES} ${CMAKE_SOURCE_DIR}/src/mapsi_protocol_ring.cpp)

add_executable(mapsi_scaled ${SCALED_SOURCES} ${CMAKE_SOURCE_DIR}/src/mapsi_protocol.cpp)
add_executable(mapsi_ring_scaled ${SCALED_SOURCES} ${CMAKE_SOURCE_DIR}/src/mapsi_protocol_ring.cpp)

set(ALL_TARGETS mapsi mapsi_ring mapsi_scaled mapsi_ring_scaled)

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

target_compile_definitions(mapsi PRIVATE MAPSI_STAR)
target_compile_definitions(mapsi_scaled PRIVATE MAPSI_STAR)
target_compile_definitions(mapsi_ring PRIVATE MAPSI_RING)
target_compile_definitions(mapsi_ring_scaled PRIVATE MAPSI_RING)

install(TARGETS ${ALL_TARGETS} RUNTIME DESTINATION bin)
