#include "coroutine.hpp"

#include <charconv>
#include <cstdio>
#include <cstring>
#include <new>
#include <system_error>

namespace {
std::size_t allocation_bytes = 0;
std::size_t deallocation_bytes = 0;
unsigned allocations = 0;
unsigned deallocations = 0;

bool parse_number(const char* text, std::uint32_t& value) {
    const auto end = text + std::strlen(text);
    const auto result = std::from_chars(text, end, value);
    return result.ec == std::errc{} && result.ptr == end && value <= 1000;
}
} // namespace

void* Counter::promise_type::operator new(std::size_t bytes) {
    void* pointer = ::operator new(bytes);
    allocation_bytes = bytes;
    ++allocations;
    return pointer;
}

void Counter::promise_type::operator delete(void* pointer, std::size_t bytes) noexcept {
    deallocation_bytes = bytes;
    ++deallocations;
    ::operator delete(pointer);
}

int main(int argc, char** argv) {
    std::uint32_t count = 0;
    std::uint32_t seed = 0;
    std::uint32_t limit = 0;
    if ((argc != 3 && argc != 4) || !parse_number(argv[1], count)
        || !parse_number(argv[2], seed)
        || (argc == 4 && !parse_number(argv[3], limit))) {
        std::fputs("usage: counter COUNT SEED [CONSUME_LIMIT] (0..1000)\n", stderr);
        return 2;
    }
    if (argc == 3) limit = count + 1;

    std::uint32_t yielded = 0;
    std::uint64_t checksum = 0;
    bool complete = false;
    {
        auto counter = benign_counter(count, seed);
        while (yielded < limit && counter.next()) {
            if (counter.value() != seed + yielded) return 3;
            checksum += counter.value();
            ++yielded;
        }
        complete = counter.done();
    }

    if (allocations != 1 || deallocations != 1 || allocation_bytes == 0
        || allocation_bytes != deallocation_bytes) return 4;

    std::printf("{\"frame_bytes\":%zu,\"allocations\":%u,\"deallocations\":%u,"
                "\"yielded\":%u,\"checksum\":%llu,\"complete\":%s}\n",
                allocation_bytes, allocations, deallocations, yielded,
                static_cast<unsigned long long>(checksum), complete ? "true" : "false");
}
