cmake_minimum_required(VERSION 3.25)

project(dlms_crypto_tool VERSION 0.1.0 LANGUAGES CXX)

include(GNUInstallDirs)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set(CMAKE_INSTALL_DEFAULT_DIRECTORY_PERMISSIONS
        OWNER_READ OWNER_WRITE OWNER_EXECUTE
        GROUP_READ GROUP_EXECUTE
        WORLD_READ WORLD_EXECUTE
    )
endif()

include(CTest)

find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto)

add_library(dlms_crypto STATIC
        src/crypto.cpp
        include/dlms_crypto_tool/crypto.hpp
)

target_compile_features(dlms_crypto PUBLIC cxx_std_20)
set_target_properties(dlms_crypto PROPERTIES CXX_EXTENSIONS OFF)

target_include_directories(dlms_crypto PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}/include"
)

target_link_libraries(dlms_crypto PUBLIC OpenSSL::Crypto)

add_executable(dlmscli
        src/main.cpp
)

target_link_libraries(dlmscli PRIVATE dlms_crypto)

if(BUILD_TESTING)
    add_executable(dlms_crypto_tests
            tests/crypto_test.cpp
    )

    target_link_libraries(dlms_crypto_tests PRIVATE dlms_crypto)

    add_test(
            NAME green_book_vectors
            COMMAND dlms_crypto_tests
    )
endif()

install(
        TARGETS dlmscli
        RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
)
install(
    FILES "${CMAKE_CURRENT_SOURCE_DIR}/LICENSE"
    DESTINATION "${CMAKE_INSTALL_DATADIR}/doc/dlms-crypto-tool"
    RENAME copyright
)

install(
    FILES "${CMAKE_CURRENT_SOURCE_DIR}/README.md"
    DESTINATION "${CMAKE_INSTALL_DATADIR}/doc/dlms-crypto-tool"
)

option(DLMS_ENABLE_DEB "Enable Debian package generation" OFF)

if(DLMS_ENABLE_DEB)
    if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
        message(FATAL_ERROR "Debian packages can only be built on Linux")
    endif()

    set(CPACK_GENERATOR "DEB")
    set(CPACK_PACKAGE_NAME "dlms-crypto-tool")
    set(CPACK_PACKAGE_VERSION "${PROJECT_VERSION}")
    set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "DLMS/COSEM security suite 0 command-line tool")
    set(CPACK_PACKAGE_CONTACT "Ricky <ricgeek99@gmail.com>")
    set(CPACK_DEBIAN_PACKAGE_MAINTAINER "${CPACK_PACKAGE_CONTACT}")
    set(CPACK_DEBIAN_PACKAGE_SECTION "utils")
    set(CPACK_DEBIAN_PACKAGE_RELEASE "1")
    set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)
    set(CPACK_DEBIAN_FILE_NAME DEB-DEFAULT)
    set(CPACK_PACKAGING_INSTALL_PREFIX "/usr")

    include(CPack)
endif()
