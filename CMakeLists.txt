cmake_minimum_required(VERSION 3.5)
project(signtool C)

set(CMAKE_C_STANDARD 11)

find_package(PkgConfig REQUIRED)
pkg_check_modules(ELF REQUIRED libelf)

add_executable(signtool main.c)
add_executable(sigverif sigverif/sigverif.c)
add_executable(dummy dummy/dummy.c)

target_link_libraries(signtool PRIVATE sodium)
target_link_libraries(signtool PRIVATE ${SODIUM_LIBRARIES} ${ELF_LIBRARIES})

target_link_libraries(sigverif PRIVATE sodium)
target_link_libraries(sigverif PRIVATE ${SODIUM_LIBRARIES} ${ELF_LIBRARIES})
