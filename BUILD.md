# Building Cyclone

## Windows (Visual Studio C++ x64) supports v145 toolset.

1. Install **Microsoft Visual Studio** (2022 or 2026) with the **Desktop development with C++** workload.
2. From PowerShell or Command Prompt in the repository root, run:

```bat
.\build.bat
```

`build.bat` automatically locates your latest Visual Studio installation via `vswhere.exe`, configures the x64 MSVC toolchain, compiles `Cyclone.exe` with `/O2 /Ob2 /Oi /Ot /GL /arch:AVX2 /openmp /std:c++17`, and cleans intermediate object files.

3. Run the verification suite:

```bat
.\run_tests.bat
.\run_exhaustive_check.bat
```

---

## Linux / WSL2 (GCC + Make)

1. Install build prerequisites (Ubuntu/Debian):

```bash
sudo apt update
sudo apt install -y build-essential g++ make git
```

2. Build `Cyclone` (displays a live compilation progress bar):

```bash
make
```

3. Run the verification suite:

```bash
python3 test_cyclone.py ./Cyclone
```

4. Clean build artifacts:

```bash
make clean
```
