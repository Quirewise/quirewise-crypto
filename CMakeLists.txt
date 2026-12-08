cmake_minimum_required(VERSION 3.21)
project(QuirewiseCrypto VERSION 0.1.0 LANGUAGES C)

# Quirewise crypto: hashes, symmetric ciphers and the RSA primitive used by the
# legacy containers. Depends only on quirewise-types (for QwStatus).

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)
include(CTest)

option(QUIREWISE_CRYPTO_BUILD_SHARED "Build as a shared library" OFF)

if(QUIREWISE_CRYPTO_BUILD_SHARED)
    set(QW_LIBRARY_TYPE SHARED)
else()
    set(QW_LIBRARY_TYPE STATIC)
endif()

if(NOT TARGET Quirewise::Types)
    if(QUIREWISE_TYPES_SOURCE_DIR)
        add_subdirectory("${QUIREWISE_TYPES_SOURCE_DIR}"
                         "${CMAKE_CURRENT_BINARY_DIR}/quirewise-types")
    else()
        find_package(QuirewiseTypes CONFIG REQUIRED)
    endif()
endif()

add_library(quirewise_crypto ${QW_LIBRARY_TYPE}
    src/aes128.c
    src/aes256.c
    src/blowfish.c
    src/blowfish_tables.c
    src/crypto.c
    src/founder_keystream.c
    src/md5.c
    src/ripemd128.c
    src/sha2.c
    src/tea.c)
add_library(Quirewise::Crypto ALIAS quirewise_crypto)
set_target_properties(quirewise_crypto PROPERTIES
    EXPORT_NAME Crypto
    OUTPUT_NAME quirewise_crypto
    POSITION_INDEPENDENT_CODE ON
    C_STANDARD 11
    C_STANDARD_REQUIRED ON)
target_compile_features(quirewise_crypto PUBLIC c_std_11)
target_include_directories(quirewise_crypto
    PUBLIC
        "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
        "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>"
    PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_link_libraries(quirewise_crypto PUBLIC Quirewise::Types)
if(MSVC)
    target_compile_options(quirewise_crypto PRIVATE /W4)
else()
    target_compile_options(quirewise_crypto PRIVATE -Wall -Wextra -Wpedantic
        -Wshadow -Wstrict-prototypes -Wmissing-prototypes)
endif()

install(TARGETS quirewise_crypto EXPORT QuirewiseCryptoTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(EXPORT QuirewiseCryptoTargets
    NAMESPACE Quirewise::
    FILE QuirewiseCryptoTargets.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/QuirewiseCrypto)

configure_package_config_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/QuirewiseCryptoConfig.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/QuirewiseCryptoConfig.cmake"
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/QuirewiseCrypto)
write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/QuirewiseCryptoConfigVersion.cmake"
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion)
install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/QuirewiseCryptoConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/QuirewiseCryptoConfigVersion.cmake"
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/QuirewiseCrypto)

if(BUILD_TESTING)
    add_executable(quirewise_crypto_test tests/crypto_test.c)
    target_compile_features(quirewise_crypto_test PRIVATE c_std_11)
    target_link_libraries(quirewise_crypto_test PRIVATE Quirewise::Crypto)
    add_test(NAME quirewise_crypto_test COMMAND quirewise_crypto_test)
endif()