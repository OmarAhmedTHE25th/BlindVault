cmake_minimum_required(VERSION 3.28)
project(BlindVault VERSION 2.2.1 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_SCAN_FOR_MODULES OFF)

option(P2P_BUILD_TESTS "Build the unit tests" ON)
option(P2P_SANITIZE "Build with AddressSanitizer + UndefinedBehaviorSanitizer (GCC/Clang only)" OFF)
option(P2P_BUILD_GUI "Build the Qt6 desktop application" OFF)
option(P2P_HARDENING "Enable OpenSSF C/C++ compiler and linker hardening flags" ON)

if(P2P_HARDENING)
    set(CMAKE_POSITION_INDEPENDENT_CODE ON)
    if(MSVC)
        add_compile_options(/GS /guard:cf)
        add_link_options(/DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA /GUARD:CF)
    else()
        add_compile_options(-Wformat -Wformat-security -fstack-protector-strong -fno-delete-null-pointer-checks)
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
            add_link_options(-Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack)
        endif()
    endif()
endif()

if (WIN32)
    add_compile_definitions(_WIN32_WINNT=0x0A00 _CRT_SECURE_NO_WARNINGS)
    if (MSVC)
        add_compile_options(/bigobj)
    endif()
endif()

# Sanitizers add checks that turn memory errors into loud crashes
if(P2P_SANITIZE)
    if(MSVC)
        message(FATAL_ERROR "P2P_SANITIZE needs GCC or Clang")
    endif()
    add_compile_options(-fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer -g)
    add_link_options(-fsanitize=address,undefined)
endif()

# Find core backend dependencies
find_package(OpenSSL REQUIRED)
find_package(Boost REQUIRED COMPONENTS system)

# ---------------- Core Static Library ----------------
add_library(blindvault_core STATIC
        src/security/identity.cpp
        src/security/trust_store.cpp
        src/security/tls_trust.cpp
        src/transport/client_node.cpp
        src/transport/server_session.cpp
        src/transport/server_node.cpp
        src/transport/control/control_client.cpp
        src/vault/at_rest_crypto.cpp
        src/vault/kms_provider.cpp
        src/vault/tokenizer.cpp
        src/vault/vault_index.cpp
        src/vault/s3_shard_backend.cpp
        src/vault/vault_gateway.cpp
)
target_include_directories(blindvault_core PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CMAKE_CURRENT_SOURCE_DIR}/include/vault
        ${CMAKE_CURRENT_SOURCE_DIR}/include/transport/client
        ${CMAKE_CURRENT_SOURCE_DIR}/include/transport/server
        ${CMAKE_CURRENT_SOURCE_DIR}/include/transport/common
        ${CMAKE_CURRENT_SOURCE_DIR}/include/transport/control
        ${CMAKE_CURRENT_SOURCE_DIR}/include/security
)
target_compile_options(blindvault_core PRIVATE
        $<$<CXX_COMPILER_ID:MSVC>:/W4>
        $<$<NOT:$<CXX_COMPILER_ID:MSVC>>:-Wall -Wextra>
)
target_link_libraries(blindvault_core PUBLIC
        OpenSSL::SSL
        OpenSSL::Crypto
        Boost::system
        ${CMAKE_DL_LIBS}
        $<$<PLATFORM_ID:Windows>:advapi32>
)

# ---------------- CLI Application ----------------
add_executable(BlindVault
        src/main.cpp
        include/vault/cli_benchmark.hpp
        include/transport/client/p2p_node.hpp
        include/security/cli_identity.hpp
        gui/log_redirect.hpp
)
target_compile_options(BlindVault PRIVATE
        $<$<CXX_COMPILER_ID:MSVC>:/W4>
        $<$<NOT:$<CXX_COMPILER_ID:MSVC>>:-Wall -Wextra>
)
target_link_libraries(BlindVault PRIVATE blindvault_core)

# ---------------- Qt 6 GUI Application ----------------
if(P2P_BUILD_GUI)
    set(CMAKE_AUTOMOC ON)
    set(CMAKE_AUTORCC ON)
    set(CMAKE_AUTOUIC ON)

    find_package(Qt6 REQUIRED COMPONENTS Core Gui Widgets)

    add_executable(BlindVault_GUI
            gui/main_gui.cpp
            gui/main_window.hpp
            gui/main_window.cpp
            gui/network_bridge.hpp
            gui/network_bridge.cpp
            gui/log_redirect.hpp
            gui/resources.qrc
    )
    if(WIN32)
        target_sources(BlindVault_GUI PRIVATE gui/blindvault.rc)
    endif()
    target_include_directories(BlindVault_GUI PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/gui
    )
    target_compile_options(BlindVault_GUI PRIVATE
            $<$<CXX_COMPILER_ID:MSVC>:/W4>
            $<$<NOT:$<CXX_COMPILER_ID:MSVC>>:-Wall -Wextra>
    )
    target_link_libraries(BlindVault_GUI PRIVATE
            blindvault_core
            Qt6::Core
            Qt6::Gui
            Qt6::Widgets
    )
endif()

# ---------------- Fuzzing (Clang only) ----------------
option(P2P_BUILD_FUZZERS "Build the libFuzzer fuzz targets (Clang only)" OFF)
if(P2P_BUILD_FUZZERS)
    if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR "P2P_BUILD_FUZZERS needs Clang (it uses libFuzzer)")
    endif()
    add_executable(fuzz_validation fuzz/fuzz_validation.cpp)
    target_compile_options(fuzz_validation PRIVATE -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined -O1 -g)
    target_link_options(fuzz_validation PRIVATE -fsanitize=fuzzer,address,undefined)
    target_link_libraries(fuzz_validation PRIVATE blindvault_core)
endif()

# ---------------- Unit tests ----------------
if(P2P_BUILD_TESTS)
    enable_testing()

    include(FetchContent)
    FetchContent_Declare(googletest
            URL https://github.com/google/googletest/archive/refs/tags/v1.14.0.zip
            URL_HASH SHA256=1f357c27ca988c3f7c6b4bf68a9395005ac6761f034046e9dde0896e3aba00e4
            DOWNLOAD_EXTRACT_TIMESTAMP TRUE
    )
    set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
    FetchContent_MakeAvailable(googletest)

    add_executable(unit_tests
            tests/test_protocol.cpp
            tests/test_validation.cpp
            tests/test_disk_budget.cpp
            tests/test_trust_store.cpp
            tests/test_identity.cpp
            tests/test_tls_trust.cpp
            tests/test_hashing.cpp
            tests/test_e2e_trust.cpp
            tests/test_vault_core.cpp
    )
    target_compile_options(unit_tests PRIVATE
            $<$<CXX_COMPILER_ID:MSVC>:/W4>
            $<$<NOT:$<CXX_COMPILER_ID:MSVC>>:-Wall -Wextra>
    )
    target_link_libraries(unit_tests PRIVATE blindvault_core GTest::gtest_main)

    include(GoogleTest)
    gtest_discover_tests(unit_tests)

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_test(NAME end_to_end
                COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/scripts/e2e_test.sh $<TARGET_FILE:BlindVault>)
    endif()
endif()

# ---------------- Microbenchmarks (Google Benchmark) ----------------
option(P2P_BUILD_BENCHMARKS "Build Google Benchmark suite for CI tracking" OFF)
if(P2P_BUILD_BENCHMARKS)
    include(FetchContent)
    set(BENCHMARK_ENABLE_TESTING OFF CACHE BOOL "" FORCE)
    set(BENCHMARK_ENABLE_GTEST_TESTS OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(googlebenchmark
            URL https://github.com/google/benchmark/archive/refs/tags/v1.9.2.zip
            URL_HASH SHA256=a13cdcd3b0e3725e371f977a2855fecd651fc0236c67da16e325b726057b15b
            DOWNLOAD_EXTRACT_TIMESTAMP TRUE
    )
    FetchContent_MakeAvailable(googlebenchmark)

    add_executable(bench_vault benchmarks/bench_vault.cpp)
    target_compile_options(bench_vault PRIVATE
            $<$<CXX_COMPILER_ID:MSVC>:/W4>
            $<$<NOT:$<CXX_COMPILER_ID:MSVC>>:-Wall -Wextra>
    )
    target_link_libraries(bench_vault PRIVATE blindvault_core benchmark::benchmark_main)
endif()

# ---------------- Windows Install & Self-Contained CPack MSI ----------------
if(WIN32)
    install(TARGETS BlindVault RUNTIME DESTINATION bin)
    if(P2P_BUILD_GUI)
        install(TARGETS BlindVault_GUI RUNTIME DESTINATION bin)
    endif()

    set(CMAKE_INSTALL_SYSTEM_RUNTIME_LIBS_SKIP FALSE)
    set(CMAKE_INSTALL_SYSTEM_RUNTIME_LIBS_NO_WARNINGS TRUE)
    set(CMAKE_INSTALL_SYSTEM_RUNTIME_DESTINATION "bin")
    include(InstallRequiredSystemLibraries)

    # NOTE: do not set a normal variable named WINDEPLOYQT_EXECUTABLE here; a normal
    # variable shadows the cache entry written by find_program() (CMP0125), which
    # previously left the configured staging script with an empty windeployqt path.
    unset(WINDEPLOYQT_EXECUTABLE)
    if(P2P_BUILD_GUI)
        set(_qt_bin_hints "")
        foreach(_qt_target IN ITEMS Qt6::windeployqt Qt6::qmake Qt6::Core)
            if(TARGET ${_qt_target})
                foreach(_prop IN ITEMS IMPORTED_LOCATION IMPORTED_LOCATION_RELEASE IMPORTED_IMPLIB IMPORTED_IMPLIB_RELEASE)
                    get_target_property(_qt_loc ${_qt_target} ${_prop})
                    if(_qt_loc)
                        get_filename_component(_qt_hint_dir "${_qt_loc}" DIRECTORY)
                        file(TO_CMAKE_PATH "${_qt_hint_dir}" _qt_hint_dir)
                        list(APPEND _qt_bin_hints "${_qt_hint_dir}" "${_qt_hint_dir}/../bin")
                    endif()
                endforeach()
            endif()
        endforeach()
        if(DEFINED Qt6_DIR AND NOT "${Qt6_DIR}" STREQUAL "")
            file(TO_CMAKE_PATH "${Qt6_DIR}/../../../bin" _qt_root_bin)
            list(APPEND _qt_bin_hints "${_qt_root_bin}")
        endif()
        if(DEFINED ENV{Qt6_DIR} AND NOT "$ENV{Qt6_DIR}" STREQUAL "")
            file(TO_CMAKE_PATH "$ENV{Qt6_DIR}/bin" _qt_env_bin)
            list(APPEND _qt_bin_hints "${_qt_env_bin}")
        endif()
        list(REMOVE_DUPLICATES _qt_bin_hints)

        find_program(WINDEPLOYQT_EXECUTABLE
            NAMES windeployqt windeployqt6
            HINTS ${_qt_bin_hints}
            REQUIRED
        )
        file(TO_CMAKE_PATH "${WINDEPLOYQT_EXECUTABLE}" WINDEPLOYQT_EXECUTABLE)
        if(NOT WINDEPLOYQT_EXECUTABLE OR NOT EXISTS "${WINDEPLOYQT_EXECUTABLE}")
            message(FATAL_ERROR "Failed to locate windeployqt executable (hints: ${_qt_bin_hints})")
        endif()
        message(STATUS "BlindVault windeployqt: ${WINDEPLOYQT_EXECUTABLE}")
        get_filename_component(_qt_bin_dir "${WINDEPLOYQT_EXECUTABLE}" DIRECTORY)
    endif()

    set(_runtime_search_dirs "")
    foreach(_ssl_target IN ITEMS OpenSSL::SSL OpenSSL::Crypto)
        if(TARGET ${_ssl_target})
            foreach(_prop IN ITEMS IMPORTED_LOCATION IMPORTED_LOCATION_RELEASE IMPORTED_IMPLIB IMPORTED_IMPLIB_RELEASE)
                get_target_property(_ssl_loc ${_ssl_target} ${_prop})
                if(_ssl_loc)
                    get_filename_component(_ssl_dir "${_ssl_loc}" DIRECTORY)
                    file(TO_CMAKE_PATH "${_ssl_dir}" _ssl_dir)
                    get_filename_component(_ssl_parent "${_ssl_dir}" DIRECTORY)
                    list(APPEND _runtime_search_dirs "${_ssl_dir}" "${_ssl_parent}/bin")
                endif()
            endforeach()
        endif()
    endforeach()
    if(DEFINED ENV{VCPKG_INSTALLATION_ROOT} AND NOT "$ENV{VCPKG_INSTALLATION_ROOT}" STREQUAL "")
        file(TO_CMAKE_PATH "$ENV{VCPKG_INSTALLATION_ROOT}/installed/x64-windows/bin" _vcpkg_global_bin)
        list(APPEND _runtime_search_dirs "${_vcpkg_global_bin}")
    endif()
    file(TO_CMAKE_PATH "${CMAKE_BINARY_DIR}/vcpkg_installed/x64-windows/bin" _vcpkg_local_bin)
    list(APPEND _runtime_search_dirs "${_vcpkg_local_bin}")
    if(DEFINED _qt_bin_dir)
        list(APPEND _runtime_search_dirs "${_qt_bin_dir}")
    endif()
    list(REMOVE_DUPLICATES _runtime_search_dirs)

    configure_file(
        "${CMAKE_CURRENT_SOURCE_DIR}/cmake/win_stage_runtime.cmake.in"
        "${CMAKE_CURRENT_BINARY_DIR}/win_stage_runtime.cmake"
        @ONLY
    )
    install(CODE "include(\"${CMAKE_CURRENT_BINARY_DIR}/win_stage_runtime.cmake\")")

    set(CPACK_PACKAGE_NAME "BlindVault")
    set(CPACK_PACKAGE_VENDOR "BlindVault")
    set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "Zero-Knowledge Banking & RegTech Storage Gateway")
    set(CPACK_PACKAGE_INSTALL_DIRECTORY "BlindVault")
    set(CPACK_PACKAGE_FILE_NAME "BlindVault-Windows-x64")
    if(NOT DEFINED CPACK_PACKAGE_VERSION OR CPACK_PACKAGE_VERSION STREQUAL "")
        set(CPACK_PACKAGE_VERSION "${PROJECT_VERSION}")
    endif()
    set(CPACK_GENERATOR "WIX")
    if(CMAKE_VERSION VERSION_GREATER_EQUAL "3.30")
        set(CPACK_WIX_VERSION 4)
    endif()
    set(CPACK_WIX_ARCHITECTURE "x64")
    set(CPACK_WIX_UPGRADE_GUID "A9F4D2E1-7C3B-4E8A-9B6F-5D2C1E8A4F73")
    set(CPACK_WIX_PRODUCT_ICON "${CMAKE_CURRENT_SOURCE_DIR}/assets/blindvault.ico")
    set(CPACK_WIX_UI_BANNER "${CMAKE_CURRENT_SOURCE_DIR}/installer/banner.bmp")
    set(CPACK_WIX_UI_DIALOG "${CMAKE_CURRENT_SOURCE_DIR}/installer/dialog.bmp")
    set(CPACK_RESOURCE_FILE_LICENSE "${CMAKE_CURRENT_SOURCE_DIR}/installer/License.rtf")
    set(CPACK_WIX_PROGRAM_MENU_FOLDER "BlindVault")
    if(P2P_BUILD_GUI)
        set(CPACK_PACKAGE_EXECUTABLES "BlindVault_GUI" "BlindVault")
    endif()
    include(CPack)
endif()
