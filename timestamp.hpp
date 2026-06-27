#ifndef TIMESTAMP_HPP
#define TIMESTAMP_HPP
#include <chrono>

static size_t timestamp_now() {
    auto now = std::chrono::system_clock::now();
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        now.time_since_epoch());
    return static_cast<size_t>(ms.count());
}
#endif 
