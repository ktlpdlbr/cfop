#include <coroutine>
#include <iostream>
#include <memory>

#include "gccpoc.h"

// A separate bounds-safe input program, used only by the safe build targets.
// The original research sources stay unchanged for the ASan-only build.
task c3()
{
    std::cout << "starting c3()" << std::endl;
    constexpr std::streamsize input_capacity = 10;
    auto input = std::make_unique<char[]>(input_capacity);
    std::cin.getline(input.get(), input_capacity);
    if (std::cin.fail())
    {
        std::cerr << "Input rejected: expected a line of at most "
                  << input_capacity - 1 << " bytes." << std::endl;
        co_return;
    }
    std::cout << "ending c3()" << std::endl;
    co_return;
}

task c2()
{
    std::cout << "starting c2()" << std::endl;
    co_await c3();
    std::cout << "ending c2()" << std::endl;
    co_return;
}

task c1()
{
    std::cout << "starting c1()" << std::endl;
    co_await c2();
    std::cout << "ending c1()" << std::endl;
    co_return;
}

int main()
{
    std::cout << "starting coroutine chain" << std::endl;
    auto handle = c1();
    handle.start();
    return std::cin.fail() ? 2 : 0;
}
