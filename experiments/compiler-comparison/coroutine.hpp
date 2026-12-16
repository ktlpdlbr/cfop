#pragma once

#include <coroutine>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <utility>

class Counter {
public:
    struct promise_type {
        std::uint32_t current = 0;

        // Defined in driver.cpp so observation remains outside the measured TU.
        static void* operator new(std::size_t bytes);
        static void operator delete(void* pointer, std::size_t bytes) noexcept;

        Counter get_return_object() noexcept {
            return Counter{std::coroutine_handle<promise_type>::from_promise(*this)};
        }
        std::suspend_always initial_suspend() noexcept { return {}; }
        std::suspend_always final_suspend() noexcept { return {}; }
        std::suspend_always yield_value(std::uint32_t value) noexcept {
            current = value;
            return {};
        }
        void return_void() noexcept {}
        void unhandled_exception() noexcept { std::terminate(); }
    };

    explicit Counter(std::coroutine_handle<promise_type> handle) noexcept
        : handle_(handle) {}
    Counter(const Counter&) = delete;
    Counter& operator=(const Counter&) = delete;
    Counter(Counter&& other) noexcept
        : handle_(std::exchange(other.handle_, {})) {}
    ~Counter() {
        if (handle_) handle_.destroy();
    }

    bool next() {
        if (handle_.done()) return false;
        handle_.resume();
        return !handle_.done();
    }
    bool done() const noexcept { return handle_.done(); }
    std::uint32_t value() const noexcept { return handle_.promise().current; }

private:
    std::coroutine_handle<promise_type> handle_;
};

Counter benign_counter(std::uint32_t count, std::uint32_t seed);
