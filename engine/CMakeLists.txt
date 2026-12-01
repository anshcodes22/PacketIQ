cmake_minimum_required(VERSION 3.16)
project(PacketIQEngine VERSION 2.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(MSVC)
    add_compile_options(/W3 /wd4244 /wd4267 /wd4996)
    add_compile_definitions(_CRT_SECURE_NO_WARNINGS _WIN32_WINNT=0x0601)
else()
    add_compile_options(-Wall -Wextra -O2)
endif()

include_directories(${CMAKE_CURRENT_SOURCE_DIR}/include)

set(CORE_SOURCES
    src/pcap_reader.cpp
    src/packet_parser.cpp
    src/sni_extractor.cpp
    src/types.cpp
    src/live_capture.cpp
    src/packet_loss_tracker.cpp
    src/json_serializer.cpp
)

set(AI_SOURCES
    src/feature_extractor.cpp
    src/ml_classifier.cpp
    src/anomaly_detector.cpp
    src/threat_scorer.cpp
    src/ai_engine.cpp
)

set(ENGINE_SOURCES
    src/connection_tracker.cpp
    src/rule_manager.cpp
    src/fast_path.cpp
    src/load_balancer.cpp
    src/dpi_engine.cpp
)

# Unified PacketIQ Engine executable
add_executable(packetiq_engine
    ${CORE_SOURCES}
    ${AI_SOURCES}
    ${ENGINE_SOURCES}
    src/main.cpp
)
target_compile_definitions(packetiq_engine PRIVATE DPI_ENABLE_AI=1)

find_package(Threads REQUIRED)
target_link_libraries(packetiq_engine PRIVATE Threads::Threads)

if(WIN32)
    target_link_libraries(packetiq_engine PRIVATE ws2_32)
endif()

install(TARGETS packetiq_engine RUNTIME DESTINATION bin)
