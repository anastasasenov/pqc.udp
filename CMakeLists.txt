cmake_minimum_required(VERSION 3.16)
project(pqc_peer C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

find_package(PkgConfig REQUIRED)
find_package(liboqs REQUIRED)

pkg_check_modules(ENET REQUIRED libenet)
pkg_check_modules(SODIUM REQUIRED libsodium)

add_executable(pqc_peer pqc_peer.c)
target_include_directories(pqc_peer PRIVATE ${ENET_INCLUDE_DIRS} ${SODIUM_INCLUDE_DIRS})
target_link_libraries(pqc_peer PRIVATE OQS::oqs ${ENET_LIBRARIES} ${SODIUM_LIBRARIES})
