cmake_minimum_required(VERSION 3.10)
project(asn_c C)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)


# Add source files
set(SOURCES
    src/main.c
    src/snmp_asn1.c
)

# Create executable
add_executable(asn_c ${SOURCES})

# Include directories
target_include_directories(asn_c PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)