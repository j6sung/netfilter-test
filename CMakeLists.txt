cmake_minimum_required(VERSION 3.10)
project(nfqnl_test C)

set(CMAKE_C_STANDARD 99)
add_executable(nfqnl_test nfqnl_test.c)

target_link_libraries(nfqnl_test netfilter_queue)

