cmake_minimum_required(VERSION 3.25)

project(dlms_crypto_tool VERSION 0.1.0 LANGUAGES CXX)

include(GNUInstallDirs)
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