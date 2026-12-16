#include "coroutine.hpp"

#include <array>

// This ordinary generator retains an array and a loop index across suspension.
// The caller and allocation observer are in a separate TU, with LTO disabled.
Counter benign_counter(std::uint32_t count, std::uint32_t seed) {
    std::array<std::uint32_t, 8> values{};
    for (std::uint32_t index = 0; index < values.size(); ++index) {
        values[index] = seed + index;
    }
    for (std::uint32_t index = 0; index < count; ++index) {
        co_yield values[index % values.size()];
        values[index % values.size()] += values.size();
    }
}
