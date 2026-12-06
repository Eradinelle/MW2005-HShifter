# Need for Speed: Most Wanted (2005) H-Shifter Support — RealManual Edition

A maintained fork of [MW2005-HShifter](https://github.com/x0reaxeax/MW2005-HShifter) by **x0reaxeax**, adapted for integration with [RealManual](https://github.com/Eradinelle/RealManual).

## About This Fork

This ASI plugin provides the native in-game direct gear-selection interface used by RealManual. The original author's reverse-engineered vehicle lookup and gear-selection mechanism form the foundation of this fork. The maintained implementation adds input validation, gear-range enforcement, initialization and error-handling improvements, Win32 build compatibility, and extensive source documentation.

RealManual is responsible for interpreting physical controller inputs and implementing the transmission and driving behavior. The ASI receives RealManual's gear-selection commands and forwards valid requests to the game's internal gear-selection function.

| Component | Responsibility |
| --- | --- |
| `MW2005-HShifter.asi` | Native direct selection of reverse, neutral and forward gears 1–7. |
| `RealManual.ahk` | H-pattern, sequential and paddle-shift logic; clutch behavior; reverse management; engine stalling and restart; handbrake and parking-brake logic; gear synchronization and input management. |
| `RealManual.ini` | Controller bindings, transmission behavior and feature configuration. |
| Joystick Gremlin, vJoy, HidHide and RealManual's Gremlin modules | Physical/virtual controller separation, pedal routing and engine-off input inhibition. |

The plugin does not implement RealManual's transmission simulation itself. It does not supply a separate controller configuration interface, read `RealManual.ini`, or provide the script with in-game gear telemetry.

## Compatibility and Requirements

- **Need for Speed: Most Wanted (2005), version 1.3 Black Edition.** Other executable versions are not supported by this fork.
- Windows and an ASI loader compatible with the game.
- [RealManual v1.4.0](https://github.com/Eradinelle/RealManual) and its supporting files, configured according to the RealManual README.
- AutoHotkey v2, Joystick Gremlin R16.2, vJoy and HidHide, as required by RealManual. These are dependencies of the integrated RealManual setup, not libraries linked into this ASI.

The plugin is a **32-bit (Win32/x86)** binary, including when the game runs on 64-bit Windows. It uses fixed addresses and data structures from the supported game executable; it does not perform executable fingerprinting or dynamically locate these game functions for other builds.

## Installation and Usage with RealManual

1. Close Need for Speed: Most Wanted completely.
2. Install a compatible ASI loader according to its instructions.
3. Download the compiled release package from [Releases](https://github.com/Eradinelle/MW2005-HShifter/releases). Extract `MW2005-HShifter.asi` and retain the accompanying license notices.
4. Place `MW2005-HShifter.asi` in the game's `scripts` directory. If replacing an existing version, back it up outside the loader's scanned directories and remove duplicate copies of the plugin from the game directory and `scripts` directory.
5. Install [RealManual](https://github.com/Eradinelle/RealManual) in its own folder and follow its complete setup procedure, including its Gremlin profile, physical controller bindings and in-game control configuration.
6. Activate the configured Gremlin profile, run `RealManual.ahk` and start the game in accordance with the RealManual setup instructions.
7. Enter gameplay and verify that the configured transmission mode selects the expected gears, including reverse and neutral. Test seventh gear only in a vehicle that supports it.

Recommended layout (ASI loader files depend on the loader used):

```text
Need for Speed Most Wanted/
├── speed.exe
└── scripts/
    ├── MW2005-HShifter.asi
    └── RealManual/
        ├── RealManual.ahk
        ├── RealManual.ini
        ├── Gremlin/
        │   ├── RealManual_Gremlin_Gamepad.py
        │   ├── RealManual_Gremlin_SimRig.py
        │   ├── RealManual_GremlinSignalSetup.ahk
        │   ├── RealManual_SetHandbrake.ahk
        │   └── Profiles/
        │       ├── NFSMW Gamepad.xml
        │       └── NFSMW SimRig.xml
        └── Utility/
            ├── RealManual_DeviceIdentityProbe.ahk
            └── RealManual_InputDetector.ahk
```

RealManual's folder may be located elsewhere; the ASI belongs in the game's loader-scanned directory. The Gremlin XML templates and their setup are documented in the [RealManual README](https://github.com/Eradinelle/RealManual#readme).

Do not unload or replace the ASI while `speed.exe` is running. The hook is designed to remain installed for the lifetime of the game process. Exit the game fully before replacing the plugin.

## Direct Gear-Selection Interface

RealManual uses a fixed keyboard command protocol to communicate with the ASI. These are internal integration commands, not controller-binding instructions:

| Command sent by RealManual | Requested gear | Native gear value |
| --- | --- | ---: |
| Top-row `0` | Reverse | 0 |
| `N` | Neutral | 1 |
| Top-row `1`–`7` | First–seventh | 2–8 |

The plugin calls the original Windows raw-input function first, inspects valid keyboard key-down records and submits recognized gear requests to NFSMW. It returns the original Windows API result and leaves the raw-input buffer unchanged. Key releases do not trigger another shift. Key-down autorepeat is not independently deduplicated; RealManual manages its command pulses and transmission state.

The valid protocol ends at seventh gear. This does not add gear ratios or a seventh gear to cars that do not have one. RealManual's configured maximum gear should match the vehicle's transmission. The game retains authority over whether a requested gear is accepted.

## Changes from the Original MW2005-HShifter Source

The following describes the maintained implementation cumulatively.

### Direct gear selection and raw-input validation (`main.c`)

- Checks the original `GetRawInputData` result for failure before inspecting its output.
- Processes only actual `RID_INPUT` payloads with non-null data, rather than treating header or buffer-size queries as input records.
- Validates the returned header length, keyboard payload length and the raw-input record's declared size before reading keyboard fields.
- Ignores mouse and other HID records; only keyboard records participate in the gear protocol.
- Ignores key-up records using `RI_KEY_BREAK`, avoiding a second shift request on release.
- Uses mutually exclusive branches for neutral, reverse and forward gear requests.
- Restricts forward commands to `1`–`7`, matching the existing native gear enum. The upstream hook accepted `8` as well, although no eighth forward gear was defined in that enum.
- Replaces the unexplained numeric key-to-gear offset with a calculation relative to `GEAR_FIRST`.
- Independently rejects native gear values outside the supported enum in `CallShiftGear`, before attempting a game call.
- Treats the returned raw-input record as read-only, preserving ordinary game input processing.

### Vehicle-object lookup (`main.c`)

- Checks that the registry-container and registry-object pointers are non-null before using them.
- Validates both registry-array boundaries, rejects reversed ranges, and requires a range consisting of complete eight-byte records.
- Returns without requesting a shift if no matching vehicle object is found.
- Documents the original lower-bound registry search and exact-key lookup, preserving their algorithm and the original vehicle-object adjustment required by the game function.

These checks reduce the risk of invalid accesses when game state is incomplete, such as during transitions or outside active gameplay. They are structural and null checks, not comprehensive validation of all game memory or object lifetimes.

### Native calling convention and build compatibility (`main.c`)

- Enforces the Win32/x86 architecture at compile time.
- Uses MSVC-compatible x86 inline assembly for the C implementation of the game's `__thiscall` invocation; the typed C++ path remains available in the source.
- Preserves the native call's object pointer, gear argument and result while rejecting unsupported values and unavailable vehicle objects before the call.
- Removes unused global last-gear and persistent worker-handle state, and explicitly marks unused callback parameters.

### Hook initialization, rollback and diagnostics (`main.c`)

- Retains the original one-shot worker initialization approach, keeping MinHook setup outside the immediate `DllMain` body.
- Releases the worker-thread handle after successful creation, without terminating the worker.
- Reports worker creation and hook installation failures through debugger output instead of showing an initialization error dialog under the DLL loader lock.
- Uses a shared MinHook diagnostic helper that reports the operation, symbolic `MH_STATUS` and numeric result. Windows API failures are reported separately with the applicable Windows error code.
- Rolls back initialized MinHook state if the target module or function cannot be resolved, or hook creation fails.
- Attempts to remove the created hook and uninitialize MinHook if activation fails; cleanup failures are reported separately.
- Clears the original-function trampoline pointer when cleanup invalidates it, while retaining it if an unsuccessful rollback may still require it.
- Emits an initialization-success message when the raw-input hook is active.
- Avoids attempting hook removal from `DLL_PROCESS_DETACH` under the loader lock. Live unloading is not supported.

### Visual Studio solution and project configuration

- Removes the x64 Debug and Release configurations from `MW2005-HShifter.sln`, retaining the x86 configurations mapped to Win32.
- Removes the corresponding x64 project configurations, compiler/linker settings and property-sheet imports from `MW2005-HShifter.vcxproj`.
- Improves the existing automatic DLL-to-ASI post-build event in both Win32 configurations by using the actual MSBuild target path, directory and name rather than assuming a solution-relative output layout.
- Quotes the post-build source and destination paths so directories containing spaces are handled correctly.

The original project already generated an ASI copy after building. The maintained fork improves the path handling of that existing procedure:

```bat
copy /Y "$(TargetPath)" "$(TargetDir)$(TargetName).asi"
```

### Vendored MinHook maintenance

The original project already uses MinHook for its raw-input detour. This fork retains its API, hook management, thread coordination, executable-memory allocator, instruction decoder and trampoline architecture.

The functional modification to the vendored library is confined to `IsExecutableAddress()` in `MinHook/buffer.c`:

- Zero-initializes `MEMORY_BASIC_INFORMATION` and explicitly rejects null addresses.
- Checks that `VirtualQuery()` succeeds before inspecting its returned memory-region information.
- Retains the original requirement for committed memory (`MEM_COMMIT`) and executable protection flags.
- Explicitly rejects `PAGE_GUARD` and `PAGE_NOACCESS` regions before checking executable protection.

These changes avoid inspecting uninitialized query results and reject unsuitable memory regions before MinHook treats them as executable code. They do not constitute comprehensive memory safety validation.

### Source documentation and maintainability

| File | Documentation or formatting changes |
| --- | --- |
| `MinHook/buffer.c` | Documents executable-memory blocks, trampoline slots and the revised executable-address validation. |
| `MinHook/buffer.h` | Adds spacing between existing function declarations. |
| `MinHook/hook.c` | Explains hook registry allocation, thread enumeration and suspension, instruction-pointer translation, synchronization, patching, queued operations and cleanup. These mechanisms are inherited; no executable-code changes were made in this file. |
| `MinHook/trampoline.c` | Explains instruction decoding, relocation, relative jumps, jump-back generation and instruction-boundary tracking without modifying the existing trampoline algorithm. |
| `MinHook/trampoline.h` | Adds spacing around existing declarations. |
| `MinHook/hde/hde32.c` | Documents the x86 compilation guard, decoder inputs, lookup tables, local variables and result initialization without changing the decoder. |

The supporting-file changes above are based on a cumulative Git comparison against the original author's repository. The public `MinHook.h` interface and the other HDE files are unchanged in that comparison. The original MinHook thread-enumeration failure handling, suspension tracking, partial-list cleanup and hook-removal instruction-pointer translation are not new features of this fork. Existing third-party copyright and license notices are retained.

Individual thread/context operations may still fail; the modifications do not guarantee that arbitrary concurrent hooks or all unsupported game states are safe.

## Troubleshooting

| Symptom | Checks |
| --- | --- |
| RealManual detects input but gears do not change | Confirm the compatible game executable, ASI loader, correct plugin placement and a single loaded copy. Check RealManual's active profile and gear-command configuration. |
| Gears change twice or behave unexpectedly | Remove conflicting native shift bindings and other scripts/mods sending the same gear commands. Follow RealManual's input setup and avoid duplicate ASI copies. |
| Seventh gear is unavailable | Verify the car actually has seventh gear and that RealManual's maximum gear permits it. |
| Clutch, reverse pedals, stalling or handbrake behavior is incorrect | Check RealManual's configuration, Gremlin script variables, vJoy outputs and HidHide setup. Those behaviors are not controlled by this ASI. |
| Game fails to start or crashes | Exit completely, verify game version and x86 build, check for incompatible or duplicate hooks, and test with the documented RealManual setup. If necessary, restore the previous known-working ASI. |

The plugin emits diagnostics through `OutputDebugStringA`, which can be captured with the Visual Studio debugger or a compatible Windows debug-output viewer. On successful hook installation, the message begins with `[MW2005-HShifter]` and reports that the raw-input hook is installed. Initialization failures identify the relevant Windows or MinHook operation. The plugin does not create a persistent log file; stderr messages may not be visible in a GUI game process.

## Building from Source

1. Clone this maintained fork or download its source archive.
2. Open `MW2005-HShifter.sln` in Visual Studio 2022 with the **Desktop development with C++** workload and a Windows 10/11 SDK installed.
3. Select **Release | x86** (project platform `Win32`). Do not select x64.
4. Build or rebuild the solution. The post-build event copies the compiled DLL to `MW2005-HShifter.asi` in the actual target output directory using `$(TargetPath)`, `$(TargetDir)` and `$(TargetName)`. Check the build output for the destination.
5. Verify that the resulting ASI is a 32-bit build and test it with RealManual using the supported game executable.
6. For redistribution, include the root MIT license and vendored MinHook license and third-party notices alongside the compiled ASI.

The full Visual Studio project, vendored MinHook sources, HDE decoder files and license notices must be retained when building from source.

## Limitations

- The fixed game addresses and reconstructed data structures are specific to the supported executable. No automatic executable compatibility check is implemented.
- The plugin validates the direct gear request and available registry structure, but cannot guarantee that every game object or memory range is valid in every state.
- The plugin returns the original raw-input API result; it does not send RealManual an acknowledgement of gear acceptance or read back the actual in-game gear.
- The game's vehicle configuration determines which gears are available.
- Live DLL unloading/reloading is not supported. Exit the game to update the plugin.
- Compatibility with other mods intercepting the same Windows API or modifying the same game internals is not guaranteed.

## Sources and Credits

- [MW2005-HShifter — x0reaxeax](https://github.com/x0reaxeax/MW2005-HShifter): original mod, native gear-selection mechanism and reverse-engineered game integration.
- [MinHook — Tsuda Kageyu and contributors](https://github.com/TsudaKageyu/minhook): API hooking library and associated trampoline infrastructure. Bundled instruction-decoder credits are retained in the third-party notices.
- [RealManual — Eradinelle](https://github.com/Eradinelle/RealManual): maintained fork, stability modifications, integration and supporting transmission/input simulation.

## License

**MIT License** — see [LICENSE](LICENSE) for the original mod and fork's license terms.

Copyright (c) 2025 x0reaxeax  
Copyright (c) 2026 Eradinelle

The vendored MinHook library is distributed under its own BSD-style license and bundled third-party terms; see [MinHook LICENSE.txt](MW2005-HShifter/MinHook/LICENSE.txt) and [AUTHORS.txt](MW2005-HShifter/MinHook/AUTHORS.txt). Preserve the original notices when redistributing source or binaries. Include the full applicable license texts in binary release packages; this README is not a substitute for them.
