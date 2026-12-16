# AddressSanitizer and bounds-safe input

AddressSanitizer (ASan) adds memory-access instrumentation and a runtime that
detects many out-of-bounds accesses and use-after-free errors. It normally stops
the program when it detects an error. It does not repair the program's input
handling. See the [GCC ASan options](https://gcc.gnu.org/onlinedocs/gcc-14.2.0/gcc/Instrumentation-Options.html#index-fsanitize_003daddress).

This folder offers a separate bounds-safe program in `src/gccpoc_safe.cpp` as
well as an ASan-only build of the original program. The bounded program limits
reads to the allocated capacity, reserves room for the
terminating null, rejects overlong input with exit status 2, and frees the buffer
automatically. It accepts at most nine input bytes per line.

The original `gccpoc_1.cpp`, `gccpoc_2.cpp`, and `gccpoc.h` are unchanged from the
repository revision. ASan requires no changes to these C++ sources: its checks
are added by the compiler and runtime. The original continuation declaration
also remains unchanged; `std::coroutine_handle` already constructs an empty
handle by default, so additional brace initialization is unnecessary.
See the [C++ specification](https://eel.is/c++draft/coroutine.handle.con).

## Build targets

Run these inside `gcc/src` on a machine with GCC's ASan runtime installed, or
inside `/opt/pocs` after copying the updated sources into a build container:

| Command | Output | Input handling |
| --- | --- | --- |
| `make` | `gccpoc` | Original deliberately unsafe input path |
| `make asan` | `gccpoc-asan` | Original input path, with ASan diagnostics |
| `make safe` | `gccpoc-safe` | Bounded heap buffer with automatic cleanup |
| `make safe-asan` | `gccpoc-safe-asan` | Bounded input, automatic cleanup, and ASan |

Use **`gccpoc-safe-asan`** for the fixed, instrumented program:

```bash
make safe-asan
./gccpoc-safe-asan
```

The ASan builds inherit the original `CXXFLAGS` and add only
`-fsanitize=address` during compilation and linking. Their default flags are:

```text
-g -O3 -std=c++20 -fcf-protection=full -fsanitize=address
```

Thus, the default and ASan-only builds use identical original C++ sources and
both retain `-O3`. ASan instrumentation still changes the generated binary and
allocation behavior. Lower optimization and frame-pointer options can make
diagnostic stack traces clearer, but they are not prerequisites for ASan.
Changing the Makefile automatically rebuilds these targets.

`make asan` by itself does not fix the original input path or its missing buffer
deallocation. A short, otherwise valid run of that original path can therefore
report a leak. The bounds-safe variants own and release their input buffer.

## Minimal Docker image for the ASan-only build

This uses the already-built original GCC image as its toolchain. It compiles the
original C++ sources with `-O3 -fsanitize=address` and opens Bash:

```bash
docker build --network none -f gcc/Dockerfile.asan-only \
  -t cfop-gcc-asan-only ./gcc
docker run --rm -it --network none cfop-gcc-asan-only
```

Inside that container, the instrumented program is `/opt/pocs/gccpoc-asan`:

```bash
./gccpoc-asan
```

This Dockerfile clears the inherited startup entrypoint and leaves the host's
ASLR setting alone. It does not select the separate bounds-safe source file.
The existing local `cfop_gcc_poc:latest` image must be present before building.

## Docker image that runs the fixed program

From the repository root:

```bash
docker build -f gcc/Dockerfile.asan -t cfop-gcc-safe-asan ./gcc
docker run --rm -i --network none --cap-drop ALL \
  --security-opt no-new-privileges cfop-gcc-safe-asan
```

Type a short line followed by Enter. The program processes one line and exits.
For a non-interactive smoke check:

```bash
printf 'hello\n' | docker run --rm -i --network none --cap-drop ALL \
  --security-opt no-new-privileges cfop-gcc-safe-asan
```

The new Dockerfile uses the authors' GCC base image, builds the fixed ASan
variant, and runs it as an unprivileged user. It explicitly replaces the original
entrypoint, so it does not write to the host's ASLR setting. No privileged
container or unconfined seccomp setting is needed.

If the authors' image has already been built locally as `cfop_gcc_poc:latest`,
it can be reused without downloading a base image:

```bash
docker build --network none --build-arg BASE_IMAGE=cfop_gcc_poc:latest \
  -f gcc/Dockerfile.asan -t cfop-gcc-safe-asan ./gcc
```

An existing container built using `COPY src` does not automatically receive
subsequent host-file edits. Build the new image to use these changes.

## Validation

The tests run only the bounds-safe variants, using ordinary text input:

```bash
make check-safe
make check-safe-asan
```

Each checks eight cases: empty line, a short line, lengths immediately below and
at the accepted boundary, two overlong lines, empty EOF, and a short final line
without a newline. Overlong input and empty EOF must be rejected; the coroutine
chain must still finish normally. The ASan checks explicitly enable leak
detection and stop-on-error behavior.

Validation used GCC 14.2.0 at `-O3` in the local authors-derived `cfop_gcc_poc:latest`
image, with the original startup entrypoint bypassed and ASLR set to 2.
All four targets compiled; both bounds-safe variants passed all eight checks.
The ASan variant produced no sanitizer diagnostics in those checks.
The packaged Docker image passed the same eight cases using its default
non-root entrypoint, and the host ASLR setting remained 2 before and after.
The original exploit script was not run as part of validation.

## What this establishes

The bounded source change prevents this input operation from exceeding its heap
buffer capacity. ASan supplies additional diagnostics for instrumented memory
accesses and intercepted library operations. Some input handling occurs in a
prebuilt libstdc++ library, so linking with ASan alone does not establish that
every write in the original input path is checked.

ASan changes allocation behavior and adds overhead. A failed run of an old
exploit would not, by itself, prove that ASan detected an overflow. This
validation claims bounds-safe behavior and clean sanitizer runs for the listed
inputs, rather than universal memory safety or proof of detecting every existing
bug. ASan is primarily a development/testing tool; its runtime is not designed
as a production security boundary. See
[AddressSanitizer's documentation](https://clang.llvm.org/docs/AddressSanitizer.html#security-considerations).
