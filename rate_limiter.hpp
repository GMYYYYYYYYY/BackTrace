#ifndef RATELIMIT_HPP
#define RATELIMIT_HPP

#include <chrono>
#include <emmintrin.h>
#include <algorithm>

class RateLimiter {
private:
  uint32_t tokens;
  uint32_t capacity;
  uint32_t refillRate;
  std::chrono::steady_clock::time_point lastRefill;

  void refill() {
    auto now = std::chrono::steady_clock::now();
    std::chrono::duration<double> elapsed = now - lastRefill;
    uint32_t newTokens = static_cast<uint32_t>(elapsed.count() * refillRate);

    if (newTokens > 0) {
      tokens = std::min(capacity, tokens + newTokens);
      lastRefill = now;
    }
  }

  bool consume() {
    refill();
    if (tokens >= 1) {
      tokens--;
      return true;
    }
    return false;
  }

public:
  RateLimiter(uint32_t rate) {
    lastRefill = std::chrono::steady_clock::now();
    refillRate = rate;
    tokens = 10000;
    capacity = 10000;
  }
  void pass() {
    while (!consume()) {
      _mm_pause();
    }
  }
};

#endif