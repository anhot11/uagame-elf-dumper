# UAGame / Arena Breakout Lite — Android ARM64 ELF dumper + `dump.cs`

Flujo reproducible para analizar el APK objetivo, compilar un **ELF ejecutable standalone para Android ARM64** con Android NDK, ejecutarlo en un emulador Android dentro de **GitHub Actions** y generar/verificar `dump.cs` + la carpeta `dump/`.

## 1. Objetivo analizado

APK:

```text
5754072_20261017010042_Shipping_lite_v1.0.516.516.0_2557108_m_Officialwebsite_2001_signed.shell.signed.apk
```

Datos verificados con `aapt dump badging`, `zipfile` y `llvm-readelf`:

| Dato | Valor |
|---|---|
| Package | `com.proximabeta.mf.liteuamo` |
| versionName / versionCode | `1.0.516.516` / `516` |
| minSdk / targetSdk | `23` / `36` |
| Motor | **Unreal Engine 4.26** (fork `MorefunUE4`, proyecto `UAGame`) |
| Binario principal | `lib/arm64-v8a/libUE4.so` (288,623,784 bytes) |
| SHA-256 de `libUE4.so` | `8159e281a4cf5b5e2cec1ee45b8c729b23892babf476bdca62503c45aae0a63b` |
| ABI nativa | solo `arm64-v8a` (67 `.so`); no hay `armeabi-v7a` en el APK |
| Evidencia UE4 | rutas `.../UE426/...`, `UnrealEngine/...`, `UAGame`, `libUE4.so` |
| OBB | `assets/main.obb.png` (1,715,248,575 bytes) = ZIP con 4 `.pak` + `.sig` |
| IL2CPP | **no** hay `libil2cpp.so` ni `global-metadata.dat` |

Conclusión: el objetivo **no es Unity IL2CPP**, es un juego **Unreal Engine 4.26**. Por eso `dump.cs` es un **dump estático de ELF + nombres de reflexión UE4** (VA, offset de archivo, longitud, hash, xrefs ARM64 verificadas), no la salida de Il2CppDumper. El formato conserva la convención `dump.cs` (`namespace`, clases, `const ulong` con RVA/VA y comentarios auditables).

## 2. Plan y aplicación de `reverse-skill`

Ruta aplicada:

1. **Router**: `master-route.ps1` → `PRIMARY -> skills/apk-reverse/SKILL.md` (R1, APK reverse).
2. **Scope**: `case-init.ps1` → `work/20261215-174302-apk-android-reverse-unity-il2cpp/scope.md` con `auth.status=granted`, `basis=offline-sample`, target autorizado por el usuario.
3. **Tool index**: `skills/tool-index.md` → `jadx`, `apktool`, `adb`, `java`, `python` disponibles; `r2`/`frida`/`ida` no disponibles localmente.
4. **Field journal**: `seed-014_unity-il2cpp-reverse.md` y `precedent-reverse.md`; se reutiliza el patrón “triage APK → identificar motor → extraer binario/metadatos → dump → validar”, adaptado a UE4.
5. **Triage APK** (`apk-reverse` paso 1): `aapt dump badging`, listado ZIP, extracción de `libUE4.so`, `AndroidManifest.xml`, DEX y OBB.
6. **Salto a nativo** (`apk-reverse` paso 6): `libUE4.so` es ELF64 AArch64 `ET_DYN`, 23 secciones, 14 segmentos, `.text` de 188 MB, `.rodata` de 17 MB, `.dynsym` con 1,319 entradas, sin `.symtab` (stripped).
7. **Dumper propio**: `src/uedump.cpp` parsea ELF64, `.dynsym`, `.dynamic`, notas, `.rela.plt`, `ANDROID_RELA`/APS2, strings de `.rodata`, nombres UE4 y xrefs ARM64 (`ADRP+ADD` / `ADR`).
8. **NDK**: `Makefile` compila `uedump-arm64-v8a`, `uedump-armeabi-v7a` y `uedump-x86_64` estáticos (sin `PT_INTERP`).
9. **Verificación local**: `tools/verify_dump.py` re-parsea el ELF de forma independiente y audita cada línea de `dump.cs`, cada string, cada nombre, cada xref y cada archivo de clase.
10. **CI + emulador**: `.github/workflows/android-emulator.yml` compila, descarga `libUE4.so` desde un release asset, ejecuta el ELF en emulador Android x86_64 con KVM y en emulador Android arm64-v8a, recupera `dump.cs` + `dump/`, valida y compara contra el baseline host.

## 3. Compilación

Requisitos: Android NDK (probado con NDK `30.0.16248370`; el workflow usa `r27c`), `make`, `g++` para el host.

```bash
# Linux / macOS / CI
export ANDROID_NDK_HOME=/path/to/android-ndk
make host
make android NDK="$ANDROID_NDK_HOME"
# o:
bash scripts/build_android.sh "$ANDROID_NDK_HOME"
```

```powershell
# Windows (PowerShell, NDK con rutas forward-slash)
$ndk = "$env:LOCALAPPDATA\Android\Sdk\ndk\30.0.16248370" -replace '\\','/'
make host
make android NDK="$ndk"
```

Salidas:

```text
build/uedump.exe             # host Windows/Linux
build/uedump-arm64-v8a       # ELF64 AArch64 EXEC estático
build/uedump-armeabi-v7a     # ELF32 ARM EXEC estático
build/uedump-x86_64          # ELF64 x86-64 EXEC estático (emulador KVM)
```

## 4. Ejecución

```bash
./build/uedump target/libUE4.so out
# genera out/dump.cs y out/dump/
python3 tools/verify_dump.py target/libUE4.so out
```

En Android:

```bash
adb push build/uedump-arm64-v8a /data/local/tmp/uedump
adb shell chmod 755 /data/local/tmp/uedump
adb push target/libUE4.so /data/local/tmp/libUE4.so
adb shell 'cd /data/local/tmp && mkdir -p uedump_out && ./uedump libUE4.so uedump_out'
adb shell 'cd /data/local/tmp/uedump_out && tar -cf /data/local/tmp/uedump_out.tar dump.cs dump'
adb pull /data/local/tmp/uedump_out.tar .
```

## 5. Resultado local ya generado y verificado

`dump.cs` y `dump/` en la raíz de este repo fueron generados con `./build/uedump target/libUE4.so .` y auditados con `tools/verify_dump.py target/libUE4.so .`.

Resumen de la auditoría local (`dump/verify/independent_report.json`):

| Comprobación | Resultado |
|---|---|
| Líneas totales de `dump.cs` | 94,193 |
| Líneas de datos de `dump.cs` auditadas | **94,134 / 94,134 OK** |
| Secciones verificadas | 23 |
| Símbolos `.dynsym` verificados | 1,319 |
| Strings `.rodata` verificados | 134,738 |
| Nombres UE4 únicos verificados | 92,793 |
| Xrefs ARM64 de nombres verificadas | 4,116 (32,267 xrefs totales a strings) |
| Archivos de clase `dump/ue4/classes/*.cs` | 4,844 (todos verificados) |
| Relocalizaciones `ANDROID_RELA` APS2 decodificadas | 2,196,944 |
| `DT_RELACOUNT` | 2,185,430 |
| `R_AARCH64_RELATIVE` decodificadas | 2,185,462 (delta 32 vs `DT_RELACOUNT`; se reporta tal cual) |
| `dump.cs` SHA-256 | `8b6058954e282635ce318b480fed9231bcff0ba7b392c7b709cb69379422e7d0` |
| `libUE4.so` SHA-256 | `8159e281a4cf5b5e2cec1ee45b8c729b23892babf476bdca62503c45aae0a63b` |

Clasificación de nombres (inferida por convención de nombres UE4; `Delegate` por sufijo `__DelegateSignature`):

| Kind | Cantidad |
|---|---:|
| `Type` (`U`/`A`/`F`/`E` + mayúscula) | 3,301 |
| `Delegate` (`*__DelegateSignature`) | 1,543 |
| `Function` (prefijos verbales UE4) | 26,767 |
| `Property` (`b` + mayúscula) | 5,864 |
| `Identifier` (resto) | 55,318 |

## 6. Estructura de `dump/`

```text
dump/
├── manifest.json
├── elf/
│   ├── header.txt
│   ├── sections.csv
│   ├── segments.csv
│   ├── symbols.csv
│   ├── dynamic.csv
│   ├── notes.txt
│   ├── relocations_summary.csv
│   ├── relocations_by_type.csv
│   ├── relocations_sample.csv
│   └── android_relocations_sample.csv
├── strings/
│   └── strings.csv                  # 134,738 strings con VA, offset, longitud, FNV-1a, xrefs
├── ue4/
│   ├── names.csv                    # 92,793 nombres únicos
│   ├── types.csv / delegates.csv / functions.csv / properties.csv / identifiers.csv
│   ├── types.txt / delegates.txt / functions.txt / properties.txt
│   ├── xrefs.csv                    # 4,116 xrefs de nombres (instrucciones verificadas)
│   ├── source_files.csv             # rutas .cpp/.h/.hpp/.c/.cc/.cxx/.inl
│   ├── lua_scripts.csv              # rutas .lua
│   ├── engine_evidence.txt          # evidencia UE426/UAGame/UnrealEngine
│   └── classes/                     # 4,844 archivos .cs (Type + Delegate)
└── verify/
    ├── offset_audit.csv             # 94,134 filas, todas OK
    ├── verify_report.json           # auto-verificación del dumper
    ├── independent_report.json      # verificación independiente Python
    └── checksums.sha256             # SHA-256 de dump.cs y todo dump/
```

## 7. Cómo se verifica cada offset/línea

`tools/verify_dump.py` no confía en las salidas del dumper: vuelve a parsear `libUE4.so` con `struct` y comprueba:

1. **Secciones**: `addr`, `offset`, `size`, `type`, `name` contra los section headers reales.
2. **Símbolos**: `value`, `size`, `type`, `bind`, `shndx`, `defined` contra `.dynsym`.
3. **Strings**: extrae de nuevo `.rodata` y compara los 134,738 strings (VA, offset, longitud, bytes, NUL, FNV-1a).
4. **Nombres**: para cada uno de los 92,793 nombres verifica VA→offset, bytes exactos, NUL, FNV-1a, ocurrencias, `kind`, y agregación de xrefs.
5. **Xrefs**: para cada fila de `xrefs.csv` verifica que `code_va` cae en sección ejecutable, que los bytes son `insn1/insn2`, que decodifican a `target_va` y que el string destino es exactamente el nombre.
6. **`dump.cs`**: cada línea `public const ulong ... // @kind=...` se parsea y se valida contra el ELF; las líneas de nombres con xrefs también decodifican su `first_xref`.
7. **Clases**: los 4,844 archivos `dump/ue4/classes/*.cs` se comprueban contra `names.csv` y contra los bytes del ELF.
8. **Relocalizaciones**: decodifica APS2 de forma independiente y compara `relocations_by_type.csv`.
9. **Integridad**: genera `checksums.sha256` de todo el árbol.

## 8. GitHub Actions + emulador Android

Workflow: `.github/workflows/android-emulator.yml`.

Jobs:

1. `build-and-host-verify`: instala NDK `r27c`, compila host + 3 ELFs Android, inspecciona cabeceras (`file`, `readelf`), descarga `libUE4.so` desde el release `target-libue4-8159e281`, ejecuta el dumper host, corre `verify_dump.py`, y publica binarios + baseline.
2. `emulator-x86_64-kvm`: habilita KVM (`/dev/kvm`), arranca emulador Android API 30 `x86_64` con `-accel on`, sube `uedump-x86_64` y `libUE4.so`, ejecuta el dumper, empaqueta `dump.cs` + `dump/` con `tar`, los recupera, valida con `verify_dump.py`, y compara byte a byte contra el baseline host (`diff -r`, `cmp`).
3. `emulator-arm64`: arranca emulador Android API 30 `x86_64` con KVM, instala `qemu-user-static` en el runner, sube `qemu-aarch64-static` + `uedump-arm64-v8a` (ELF64 AArch64 estático) al guest Android, ejecuta el binario ARM64 mediante `qemu-aarch64-static` dentro del emulador, recupera y valida los resultados, y los compara contra el baseline host.

Nota ARM64: el emulador Android actual (QEMU2) en host x86_64 no soporta imágenes `arm64-v8a` (`FATAL | Avd's CPU Architecture 'arm64' is not supported by the QEMU2 emulator on x86_64 host`). Por eso el job ARM64 usa el emulador Android x86_64 con KVM y ejecuta el ELF AArch64 con `qemu-aarch64-static` (user-mode) dentro del guest. El binario ARM64 se compila con `-fno-emulated-tls` para que `PT_TLS` tenga alineación 64 (Bionic/qemu-user rechazan `p_align=8` en ARM64).

El APK completo (1.88 GB) no se sube a Git; el objetivo de análisis `libUE4.so` se publica como release asset (288 MB) para que CI lo descargue con `gh release download`.

### Resultado CI

Run final: <https://github.com/anhot11/uagame-elf-dumper/actions/runs/49680821308> (3/3 jobs **success**)

- `build-and-host-verify`: **success**.
- `emulator-x86_64-kvm`: **success**; el ELF x86_64 se ejecutó dentro del emulador Android API 30 con KVM, `verify_dump.py` dio `"ok": true` y `diff -r`/`cmp` contra el baseline host dieron **idénticos** (`HOST_VS_EMULATOR_X86_64=IDENTICAL`).
- `emulator-arm64`: **success**; el ELF ARM64 (`uedump-arm64-v8a`) se ejecutó con `qemu-aarch64-static` dentro del emulador Android x86_64 con KVM, `verify_dump.py` dio `"ok": true` y `diff -r`/`cmp` contra el baseline host dieron **idénticos** (`HOST_VS_EMULATOR_ARM64_QEMU_USER=IDENTICAL`).

Evidencia detallada: `docs/CI_EVIDENCE.md` e informe: `docs/2026-12-15-reverse-uagame-elf-dumper-report.md`.

## 9. Limitaciones y siguiente paso

- `libUE4.so` está stripped: no hay `.symtab`; los nombres UE4 se recuperan de `.rodata` y las xrefs de código se localizan por decodificación ARM64. `Type`/`Function`/`Property` son **inferencias por convención**, no layouts de `UClass`/`UFunction`/`FProperty`.
- `dump.cs` es un dump estático de nombres/VA/xrefs, no un SDK runtime con herencia y offsets de miembros. El siguiente paso para un SDK UE4 completo es volcar `GObjects`/`GNames` en runtime (por ejemplo con un hook en el proceso del juego o un loader que inicialice `libUE4.so`) y mapear `UClass::Children`, `UFunction::FunctionFlags` y `FProperty::Offset`.
- Los `.pak` de `main.obb.png` están cifrados/empaquetados; no se extrajeron assets en esta fase.
- El emulador Android x86_64 con KVM ejecuta el build x86_64 de forma nativa y el build ARM64 mediante `qemu-aarch64-static` user-mode dentro del guest; no se usa una imagen de sistema `arm64-v8a` porque QEMU2 en host x86_64 no la soporta.
