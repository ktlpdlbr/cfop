CXX := g++
CXXFLAGS := -g -O3 -std=c++20 -fcf-protection=full
TARGET := gccpoc
SRC := gccpoc_1.cpp gccpoc_2.cpp
HEADERS := gccpoc.h
SAFE_SRC := gccpoc_safe.cpp gccpoc_2.cpp
ASAN_CXXFLAGS ?= $(CXXFLAGS) -fsanitize=address
PYTHON ?= python3

all: $(TARGET)

$(TARGET): $(SRC) $(HEADERS) Makefile
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $(SRC) $(LDFLAGS) $(LDLIBS) -o $@

asan: gccpoc-asan

gccpoc-asan: $(SRC) $(HEADERS) Makefile
	$(CXX) $(CPPFLAGS) $(ASAN_CXXFLAGS) $(SRC) $(LDFLAGS) $(LDLIBS) -o $@

safe: gccpoc-safe

gccpoc-safe: $(SAFE_SRC) $(HEADERS) Makefile
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $(SAFE_SRC) $(LDFLAGS) $(LDLIBS) -o $@

safe-asan: gccpoc-safe-asan

gccpoc-safe-asan: $(SAFE_SRC) $(HEADERS) Makefile
	$(CXX) $(CPPFLAGS) $(ASAN_CXXFLAGS) $(SAFE_SRC) $(LDFLAGS) $(LDLIBS) -o $@

check-safe: safe
	$(PYTHON) test_safe_input.py ./gccpoc-safe

check-safe-asan: safe-asan
	$(PYTHON) test_safe_input.py ./gccpoc-safe-asan

clean:
	rm -f $(TARGET) gccpoc-asan gccpoc-safe gccpoc-safe-asan

.PHONY: all asan safe safe-asan check-safe check-safe-asan clean
