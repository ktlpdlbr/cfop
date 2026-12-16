# Measured compiler comparison

Run (UTC): 2026-12-15T22:12:26.148889+00:00

- GCC: `g++ (Ubuntu 13.2.0-23ubuntu4) 13.2.0`
- Clang: `Ubuntu clang version 19.1.3 (++20241102100914+ab51eccf88f5-1~exp1~20241102221031.59)`

All sizes are bytes. Function bytes sum only the coroutine factory and its generated helpers,
including cold clones. TU code includes all executable sections in `coroutine.o`, including
inline/header helpers and padding. Instrumentation counts cover the selected coroutine functions.

## Baseline

Flags: `-fcf-protection=none -fno-stack-protector`

| Configuration | Frame allocation | Coroutine function bytes | TU code bytes | ENDBR64 | Stack-check failure refs |
| --- | ---: | ---: | ---: | ---: | ---: |
| GCC `-O0` | 96 | 1209 | 1680 | 0 | 0 |
| GCC `-O2` | 96 | 381 | 389 | 0 | 0 |
| Clang `-O0` | 72 | 4381 | 5125 | 0 | 0 |
| Clang `-O2` | 72 | 200 | 218 | 0 | 0 |

## Instrumented

Flags: `-fcf-protection=full -fstack-protector-strong`

| Configuration | Frame allocation | Coroutine function bytes | TU code bytes | ENDBR64 | Stack-check failure refs |
| --- | ---: | ---: | ---: | ---: | ---: |
| GCC `-O0` | 96 | 1343 | 2007 | 6 | 4 |
| GCC `-O2` | 96 | 389 | 393 | 3 | 0 |
| Clang `-O0` | 72 | 4439 | 5433 | 4 | 1 |
| Clang `-O2` | 72 | 212 | 222 | 3 | 0 |

## Findings for this workload

- Baseline frame requests: GCC 96 bytes at `-O0` and 96 at `-O2`; Clang 72 and 72 bytes, respectively.
- Baseline coroutine function bytes fall from 1209 to 381 for GCC (68.5% smaller), and from 4381 to 200 for Clang (95.4% smaller).
- The instrumented rows show emitted landing instructions and stack-check failure references. Counts are per instruction/reference, not per protected function; one function may contain several.

### Generated functions in the baseline builds

| Configuration | Function | Bytes |
| --- | --- | ---: |
| GCC `-O0` | actor | 901 |
| GCC `-O0` | destroy | 47 |
| GCC `-O0` | factory | 261 |
| GCC `-O2` | actor | 270 |
| GCC `-O2` | actor / cold | 2 |
| GCC `-O2` | destroy | 10 |
| GCC `-O2` | factory | 99 |
| Clang `-O0` | factory | 1294 |
| Clang `-O0` | cleanup | 1043 |
| Clang `-O0` | destroy | 1051 |
| Clang `-O0` | resume | 993 |
| Clang `-O2` | factory | 70 |
| Clang `-O2` | destroy | 10 |
| Clang `-O2` | resume | 120 |

The symbol dumps show GCC's factory, actor, and destroy functions; at `-O2` the actor also has
a cold clone. Clang emits factory, resume, destroy, and cleanup functions at `-O0`, with the
separate cleanup function absent at `-O2`. The retained disassembly shows the corresponding
lowered state machines. These symbol roles describe these compiler builds, not a portable ABI.

## Interpretation limits

The allocation request is observed through `promise_type::operator new`; it excludes allocator
metadata and is not a stack-frame size or a portable coroutine ABI. Separate translation units
and disabled LTO keep creation and lifetime management separate. All builds must execute exactly
one observed allocation and deallocation per trial; an elided allocation fails the experiment.

All 48 trials passed value, checksum, completion, allocation, and cleanup checks.
Trials include empty and single-value generators, repeated suspension, two seeds, and destruction
before completion (including destruction without resumption). These are correctness checks, not timing trials.

ENDBR64 instructions and object GNU property notes show emitted CET-related instrumentation.
They do not establish active IBT or shadow-stack enforcement. Inspect both object and executable
notes in the evidence directory; linking startup objects can change the final properties.
A stack-check failure reference indicates an emitted stack-canary failure path in a selected
function; its absence does not measure heap-frame integrity. Clang's CFI sanitizer is not enabled.

This is an independent code-generation experiment on one benign program and one toolchain environment.
It does not test exploitation, establish a defense bypass, or vary the attacker threat model.
