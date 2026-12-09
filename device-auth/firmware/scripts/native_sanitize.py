# Link the native test binary with AddressSanitizer + UBSan, so an out-of-bounds read/write
# or undefined behaviour in the core FAILS the unit tests instead of passing silently.
Import("env")
env.Append(LINKFLAGS=["-fsanitize=address,undefined"])
