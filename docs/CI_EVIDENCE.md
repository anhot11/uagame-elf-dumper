# Evidencia CI — GitHub Actions + emulador Android

Workflow: `.github/workflows/android-emulator.yml`

## Run final

- Run ID: `49667161974`
- URL: <https://github.com/anhot11/uagame-elf-dumper/actions/runs/49667161974>
- Commit: `7e53d80` (`Fix dump.cs hash reporting in independent verifier`)

### Job `build-and-host-verify`

- Resultado: **success**
- NDK: `r27c` (instalado por `nttld/setup-ndk@v1`)
- Compilación: `make host android` → `uedump`, `uedump-arm64-v8a`, `uedump-armeabi-v7a`, `uedump-x86_64`
- `libUE4.so` descargado del release `target-libue4-8159e281` y verificado con SHA-256 `8159e281a4cf5b5e2cec1ee45b8c729b23892babf476bdca62503c45aae0a63b`
- Baseline host: `dump.cs` SHA-256 `8b6058954e282635ce318b480fed9231bcff0ba7b392c7b709cb69379422e7d0`; `verify_dump.py` `"ok": true`

### Job `emulator-x86_64-kvm`

- Resultado: **success**
- Emulador: API 30, `google_apis`, `x86_64`, `pixel_2`, `-accel on` con KVM (`/dev/kvm`)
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

### Job `emulator-arm64`

- Resultado: **pendiente/en ejecución** en el momento de escribir este archivo; se actualiza al completar.
- Emulador: API 30, `google_apis`, `arm64-v8a`, `pixel_2`, `disable-linux-hw-accel: true` (TCG en runner x86_64)
- Binario a ejecutar en el guest: `uedump-arm64-v8a` (ELF64 AArch64 estático, sin `PT_INTERP`)
- Validaciones: `verify_dump.py` + `diff -r` + `cmp` contra baseline host.

## Run anterior (referencia)

- Run ID: `49666097918` — `build-and-host-verify` success, `emulator-x86_64-kvm` success, `emulator-arm64` en ejecución.
- El run anterior usaba el verificador con el bug de reporte de `dump_cs_sha256` (reportaba el hash del último archivo del checksum); corregido en `7e53d80` y re-ejecutado en `49667161974`.
