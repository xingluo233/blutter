# B(l)utter
Flutter Mobile Application Reverse Engineering Tool by Compiling Dart AOT Runtime

Currently the application supports only Android libapp.so (arm64 only).
Also the application is currently work only against recent Dart versions.

For high priority missing features, see [TODO](#todo)


## Environment Setup
This application uses C++20 Formatting library. It requires very recent C++ compiler such as g++>=13, Clang>=16.

I recommend using Linux OS (only tested on Deiban sid/trixie) because it is easy to setup.

### Debian Unstable (gcc 13)
**_NOTE:_**
Use ONLY Debian/Ubuntu version that provides gcc>=13 from its own main repository.
Using ported gcc to old Debian/Ubuntu version does not work.

- Install build tools and depenencies
```
apt install python3-pyelftools python3-requests git cmake ninja-build \
    build-essential pkg-config libicu-dev libcapstone-dev
```

### Windows
- Install git and python 3
- Install latest Visual Studio with "Desktop development with C++" and "C++ CMake tools"
- Install required libraries (libcapstone and libicu4c)
```
python scripts\init_env_win.py
```
- Start "x64 Native Tools Command Prompt"

### macOS Sequoia
- Install XCode
- Install required tools
```
brew install cmake ninja pkg-config icu4c capstone
pip3 install pyelftools requests
```

### macOS Ventura and Sonoma (clang 16)
- Install XCode
- Install clang 16 and required tools
```
brew install llvm@16 cmake ninja pkg-config icu4c capstone
pip3 install pyelftools requests
```

## Usage
Extract "lib" directory from apk file
```
python3 blutter.py path/to/app/lib/arm64-v8a out_dir
```
The blutter.py will automatically detect the Dart version from the flutter engine and call executable of blutter to get the information from libapp.so.

If the blutter executable for required Dart version does not exists, the script will automatically checkout Dart source code and compiling it.

## Update
You can use ```git pull``` to update and run blutter.py with ```--rebuild``` option to force rebuild the executable
```
python3 blutter.py path/to/app/lib/arm64-v8a out_dir --rebuild
```

## Output files
- **asm/\*** libapp assemblies with symbols
- **blutter_frida.js** the frida script template for the target application
- **blutter_splyra.lua** a ready-to-run [Splyra](https://github.com/splyra-dev/Splyra) hook script (see below)
- **objs.txt** complete (nested) dump of Object from Object Pool
- **pp.txt** all Dart objects in Object Pool


## Splyra Hook Script
`blutter_splyra.lua` is a self-contained [Splyra](https://github.com/splyra-dev/Splyra) script that
hooks the analyzed `libapp.so` at runtime and decodes Dart objects with the class and field
information recovered by B(l)utter.

```bash
splyra -p com.example.app -s blutter_splyra.lua
```

The generated script contains:
- `Classes[cid]` - every class with its instance size, field offsets, field names, unboxed field
  bitmap and the layout needed to read String / List / Map / Set / Closure / TypedData
- a compact symbol table (offset, full name, static flag, size and parameter names)
- a Dart object decoder (Smi, Mint, Double, Bool, String, List, Map, Set, Closure, TypedData and
  nested instances) that resolves compressed pointers through the Dart heap base in `x28`

Runtime API (global `Blutter` table):

| API | Description |
| :-- | :-- |
| `Blutter.hook(nameOrOffset, opts)` | install `Native.attach` on a Dart function; `opts = { args, ret, depth, name, onEnter, onLeave }` |
| `Blutter.hookAll(pattern, opts, limit)` | hook every function whose full name contains `pattern` |
| `Blutter.fmt(taggedValue, depth)` | render a Dart tagged value as text |
| `Blutter.str(value)` / `Blutter.int(value)` | extract a Lua string / integer from a tagged value |
| `Blutter.arg(ctx, i)` | read the i-th Dart stack argument |
| `Blutter.sym(offset)` / `Blutter.addr(name)` | symbol lookup |
| `Blutter.names()` / `Blutter.addrInfo()` | symbol tables |

Notes and limits:
- Dart AOT must be hooked with `Native.attach`; the generated script never uses `Native.hook`.
- Splyra allows at most 64 concurrent `attach` hooks. `hookAll` also skips functions smaller than
  the inline-hook patch size, because patching them would corrupt the neighbouring functions.
- Apps built with `--obfuscate` expose no readable identifiers. Use the offsets printed in
  `asm/` or `ida_script/` with `Blutter.hook(0x1234, ...)` instead.
- `blutter ... --no-splyra-syms` generates the script without the symbol table (smaller file).

## Directories
- **bin** contains blutter executables for each Dart version in "blutter_dartvm\<ver\>\_\<os\>\_\<arch\>" format
- **blutter** contains source code. need building against Dart VM library
- **build** contains building projects which can be deleted after finishing the build process
- **dartsdk** contains checkout of Dart Runtime which can be deleted after finishing the build process
- **external** contains 3rd party libraries for Windows only
- **packages** contains the static libraries of Dart Runtime
- **scripts** contains python scripts for getting/building Dart


## Generating Visual Studio Solution for Development
I use Visual Studio to delevlop Blutter on Windows. ```--vs-sln``` options can be used to generate a Visual Studio solution.
```
python blutter.py path\to\lib\arm64-v8a build\vs --vs-sln
```

## TODO
- More code analysis
  - Function arguments and return type
  - Some psuedo code for code pattern
- Generate better Frida script
  - More internal classes
  - Object modification
- Obfuscated app (still missing many functions)
- Reading iOS binary
- Input as apk or ipa
