# GCC and Clang: benign C++20 coroutine comparison

This independent experiment compiles the same ordinary generator with GCC and
Clang at `-O0` and `-O2`. It measures coroutine allocation size, generated code
size, and emitted security instrumentation. It adds a quantitative experiment
alongside the repository's original reproduction artifacts.

Read the [measured results and analysis](results/table.md). The recorded run used
GCC **13.2.0** and Clang **19.1.3** in the same Ubuntu 24.04.1 image, with GNU
binutils 2.42 and the same libstdc++ library and header release. The exact versions,
library hash, source hashes, and local image ID are in
[metrics.json](results/metrics.json). This is a comparison of these versions;
it does not substitute a measurement of GCC 14.2 from the original GCC image.

## Reproduce

From the repository root, use the existing local Clang image, which contains both
compilers:

```bash
python3 experiments/compiler-comparison/run.py --docker-image cfop_clang_poc:latest
```

The runner resolves the image tag to its local content ID before running. This
recorded run used:

```text
sha256:0a3306f4473262abec16a254bbb9a5753ed09fe640c18aae46cfede900198078
```

The runner overrides the image entrypoint, uses an unprivileged container with
networking disabled, and leaves ASLR settings alone. It mounts the experiment
source read-only and its build directory writable. It does not run the supplied
exploit programs or their startup scripts.

With GCC, Clang, Python 3, and GNU `nm`, `objdump`, `readelf`, `size`, and `ldd`
installed locally on Linux x86-64:

```bash
python3 experiments/compiler-comparison/run.py
```

Compiler executable names can be selected with `--gcc` and `--clang`. To keep a
new toolchain's results separate:

```bash
python3 experiments/compiler-comparison/run.py \
  --gcc g++-14 --clang clang++-19 \
  --output experiments/compiler-comparison/results-local
```

Only the Docker mode was exercised in the recorded run. Reproduction on another
toolchain may produce different measurements.

## Workload and controls

[`coroutine.cpp`](coroutine.cpp) yields a sequence using an eight-element array
and a loop index that survive suspension. The promise initially and finally
suspends; the owning `Counter` object destroys the coroutine.
[`driver.cpp`](driver.cpp) observes the allocation and consumes the generator
through standard `std::coroutine_handle` operations.

Both compilers use the same source and the following common flags:

```text
-std=c++20 -Wall -Wextra -Wpedantic -Werror -fPIE -fno-lto
```

The runner applies each combination of compiler, optimization, and profile:

| Profile | Additional flags |
| --- | --- |
| Baseline | `-fcf-protection=none -fno-stack-protector` |
| Instrumented | `-fcf-protection=full -fstack-protector-strong` |

The baseline explicitly controls these instrumentation options; it does not
represent every distribution's default flags. Linking uses `-pie`. The coroutine
and driver compile separately with LTO disabled. This keeps the factory out of
the consuming translation unit and avoids whole-program lifetime optimization
eliminating the allocation being measured. There are no artificial barriers in
the coroutine body.

Each of the eight builds runs six correctness cases: zero yields, one yield,
multiple yields with two seeds, destruction after partial consumption, and
destruction without resumption. The checks require the expected sequence,
checksum and completion state, exactly one allocation and deallocation, and
matching allocation/deallocation sizes. Allocation elision causes a failed
measurement instead of a misleading zero-byte result.

## What the numbers mean

- **Frame allocation:** the byte request passed to the promise's allocation
  function. This includes the compiler's coroutine state and padding, excluding
  allocator bookkeeping. It is distinct from native call-stack usage.
- **Coroutine function bytes:** the sum of symbol sizes for `benign_counter` and
  its generated actor/resume, destroy, cleanup, and cold clones in `coroutine.o`.
  This excludes driver code, allocation observation, and separately emitted
  header helpers.
- **TU code bytes:** the sum of all executable sections in `coroutine.o`,
  including separately emitted inline/header helpers and section padding.
  Neither code-size metric is the executable's total file size, a dynamic
  instruction count, or a runtime performance measurement.
- **ENDBR64:** the static instruction count inside the selected coroutine
  functions, including any exception landing pads. It is not a function count.
- **Stack-check failure references:** occurrences of `__stack_chk_fail` in those
  functions' disassembly and relocations. A function may have multiple failure
  paths. Header helpers and the driver are outside this count.

The instrumented profile requests CET-related code generation and stronger
stack-protector heuristics, as described in the
[GCC instrumentation documentation](https://gcc.gnu.org/onlinedocs/gcc-13.2.0/gcc/Instrumentation-Options.html)
and [Clang argument reference](https://clang.llvm.org/docs/ClangCommandLineReference.html#cmdoption-clang-fcf-protection).
Stack-protector eligibility depends on objects that remain on the native stack.
This experiment does not corrupt any object or test whether a canary detects an
error in the coroutine's heap allocation.

The recorded instrumented object files **and final executables** carry IBT and
SHSTK GNU properties. Those markers and ENDBR64 emission do not demonstrate
runtime enforcement: the
[Linux shadow-stack documentation](https://docs.kernel.org/arch/x86/shstk.html)
distinguishes capability markers from loader/runtime enablement.
[Clang's CFI sanitizer](https://clang.llvm.org/docs/ControlFlowIntegrity.html)
is a separate configuration and is not enabled here.

## Evidence and report use

- [Results and analysis](results/table.md), [CSV](results/metrics.csv), and
  [report-ready LaTeX table](results/table.tex).
- [Structured measurements](results/metrics.json), including per-function sizes,
  instruction/reference counts, trial results, tool versions, and provenance.
- [Exact commands and captured output](results/commands.json), including
  compiler diagnostics and include search paths.
- [Raw evidence](results/evidence/): symbol tables, disassembly with relocations,
  object and executable notes, section sizes, library dependencies, compiler
  macros, and trial results for each build.

The LaTeX table requires `booktabs`; its `Frame`, `Functions`, `TU code`, `ENDBR`,
and `SSP refs` columns have the definitions above. The report's existing
reproduction narrative was left unchanged.

These measurements support an independent comparison of code generation for one
benign workload. They do not establish exploit reliability, a defense bypass,
relative compiler security, or a variation of the attacker threat model. In
particular, this experiment **does not independently satisfy the threat-model
variation requirement**.
