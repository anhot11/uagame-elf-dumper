# Evidencia CI — GitHub Actions + emulador Android

Workflow: `.github/workflows/android-emulator.yml`

## Run final

- Run ID: `49680821308`
- URL: <https://github.com/anhot11/uagame-elf-dumper/actions/runs/49680821308>
- Commit: `f4cfda5` (`Compute checksums after final independent report`)
- Resultado global: **success** (3/3 jobs)

### Job `build-and-host-verify`

- Resultado: **success**
- NDK: `r27c` (instalado por `nttld/setup-ndk@v1`)
- Compilación: `make host android` → `uedump`, `uedump-arm64-v8a`, `uedump-armeabi-v7a`, `uedump-x86_64`
- `libUE4.so` descargado del release `target-libue4-8159e281` y verificado con SHA-256 `8159e281a4cf5b5e2cec1ee45b8c729b23892babf476bdca62503c45aae0a63b`
- Baseline host: `dump.cs` SHA-256 `8b6058954e282635ce318b480fed9231bcff0ba7b392c7b709cb69379422e7d0`; `verify_dump.py` `"ok": true`

### Job `emulator-x86_64-kvm`

- Resultado: **success**
- Runner: `ubuntu-24.04`; emulador API 30, `google_apis`, `x86_64`, `pixel_2`, `-accel on` con KVM (`/dev/kvm`)
- Binario ejecutado en el guest: `uedump-x86_64` (ELF64 x86-64 estático, sin `PT_INTERP`)
- Salida del guest (`emulator_x86_64_run.log`):

```text
[uedump] loaded target/libUE4.so size=288623784 sha256=8159e281a4cf5b5e2cec1ee45b8c729b23892babf476bdca62503c45aae0a63b
[uedump] strings=134738
[uedump] names=92793
[uedump] xrefs=32267 name_xrefs=4116
[uedump] class files=4844
[uedump] dump.cs lines=94193 audit_ok=94134 audit_mismatch=0
```

- Verificación independiente en el runner (`emulator_x86_64_verify.log`): `"ok": true`, `"errors": []`, `dump_cs_sha256 = 8b6058954e282635ce318b480fed9231bcff0ba7b392c7b709cb69379422e7d0`
- `diff -r host_out/dump emulator_x86_64_out/dump` y `cmp host_out/dump.cs emulator_x86_64_out/dump.cs`: **idénticos** (`HOST_VS_EMULATOR_X86_64=IDENTICAL`)
- Artefacto: `emulator-x86_64-evidence` (`emulator_x86_64_out.tar` 63,648,768 bytes, logs)

### Job `emulator-arm64` (KVM + `qemu-aarch64-static`)

- Resultado: **success**
- Runner: `ubuntu-24.04`; emulador API 30 `x86_64` con KVM; `qemu-user-static` instalado en el runner y `qemu-aarch64-static` subido al guest Android
- Binario ejecutado dentro del guest: `uedump-arm64-v8a` (ELF64 AArch64 estático, `PT_TLS` con `p_align=0x40` gracias a `-fno-emulated-tls`)
- Comando en el guest: `./qemu-aarch64-static ./uedump-arm64 target/libUE4.so uedump_out`
- Salida del guest (`emulator_arm64_run.log`):

```text
[uedump] loaded target/libUE4.so size=288623784 sha256=8159e281a4cf5b5e2cec1ee45b8c729b23892babf476bdca62503c45aae0a63b
[uedump] strings=134738
[uedump] names=92793
[uedump] xrefs=32267 name_xrefs=4116
[uedump] class files=4844
[uedump] dump.cs lines=94193 audit_ok=94134 audit_mismatch=0
```

- Verificación independiente (`emulator_arm64_verify.log`): `"ok": true`, `"errors": []`, `dump_cs_sha256 = 8b6058954e282635ce318b480fed9231bcff0ba7b392c7b709cb69379422e7d0`
- `diff -r` y `cmp` contra baseline host: **idénticos** (`HOST_VS_EMULATOR_ARM64_QEMU_USER=IDENTICAL`)
- Artefacto: `emulator-arm64-evidence` (`emulator_arm64_out.tar` 63,648,768 bytes, logs)

## Notas de intentos previos

- El emulador Android actual (QEMU2) en host x86_64 no soporta imágenes de sistema `arm64-v8a`: `FATAL | Avd's CPU Architecture 'arm64' is not supported by the QEMU2 emulator on x86_64 host`. El job ARM64 usa por eso el emulador x86_64 con KVM + `qemu-aarch64-static` user-mode dentro del guest.
- Un primer binario ARM64 estático con `PT_TLS p_align=8` fue rechazado por Bionic/qemu-user (`executable's TLS segment is underaligned ... needs to be at least 64 for ARM64 Bionic`); se corrigió con `-fno-emulated-tls` y un `thread_local alignas(64)`.
- El run `49667161974` tenía `build-and-host-verify` y `emulator-x86_64-kvm` en success, pero `emulator-arm64` falló por el timeout de la imagen ARM64 no soportada. El run `49679093855` fue el primer run con los 3 jobs en success; el run final `49680821308` repite los 3 jobs en success con el verificador de checksums corregido.
