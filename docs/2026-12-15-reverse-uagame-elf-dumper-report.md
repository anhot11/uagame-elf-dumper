# Informe de ingeniería inversa — UAGame / Arena Breakout Lite (Android ARM64, UE 4.26)

- Fecha: 2026-12-15
- Caso: `20261215-174302-apk-android-reverse-unity-il2cpp`
- Skill primaria: `apk-reverse` (R1), con `docs-generator` y `diagram-generator` para este informe.
- Target: `5754072_20261017010042_Shipping_lite_v1.0.516.516.0_2557108_m_Officialwebsite_2001_signed.shell.signed.apk`
- Repo: <https://github.com/anhot11/uagame-elf-dumper>
- Release del objetivo: <https://github.com/anhot11/uagame-elf-dumper/releases/tag/target-libue4-8159e281>

## 1. Resumen ejecutivo

El APK es **Arena Breakout Lite** (`com.proximabeta.mf.liteuamo`, `1.0.516.516`), construido con **Unreal Engine 4.26** (fork `MorefunUE4`, proyecto `UAGame`), no con Unity IL2CPP. El binario principal es `lib/arm64-v8a/libUE4.so` (288,623,784 bytes, ELF64 AArch64 `ET_DYN`, stripped). Se desarrolló `uedump`, un dumper ELF standalone compilado con Android NDK para `arm64-v8a`, `armeabi-v7a` y `x86_64`, que genera `dump.cs` + `dump/` y audita cada VA/offset contra el binario. La verificación independiente local pasó con **94,134/94,134 líneas de datos OK, 0 mismatches**.

## 2. Autorización y alcance

`work/20261215-174302-apk-android-reverse-unity-il2cpp/scope.md`:

- `auth.status=granted`, `basis=offline-sample`
- Activo: APK local aportado por el usuario + `libUE4.so` extraído.
- Superficies: APK, ELF nativo, emulador Android, GitHub Actions.
- Fuera de alcance: ejecución del juego completo, compras reales, tráfico de red.

## 3. Cadena Evidence → Finding → Path

### Evidence

| ID | Evidencia | Fuente |
|---|---|---|
| E-1 | `package=com.proximabeta.mf.liteuamo`, `versionName=1.0.516.516`, `minSdk=23`, `targetSdk=36` | `aapt dump badging` |
| E-2 | 67 `.so` solo en `lib/arm64-v8a`; `libUE4.so` 288,623,784 bytes; sin `libil2cpp.so` | listado ZIP del APK |
| E-3 | `libUE4.so`: ELF64, little-endian, `ET_DYN`, `EM_AARCH64`, 23 secciones, 14 segmentos, `.text` 0xb35c228 bytes, `.rodata` 0x10588b4 bytes, `.dynsym` 1,319 entradas, sin `.symtab` | `llvm-readelf -h -S -l --dyn-syms` |
| E-4 | Rutas `.../UE426/...`, `UnrealEngine/...`, `UAGame`, `MorefunUE4`, `R6Game`; `assets/UE4CommandLine.txt` = `../../../UAGame/UAGame.uproject -NoAudioMixer` | strings de `.rodata` + archivo del APK |
| E-5 | `assets/main.obb.png` = ZIP con `pakchunk0/33/41/55-Android_ASTC.pak` + `.sig` | `zipfile` |
| E-6 | 134,738 strings en `.rodata`; 92,793 identificadores UE4 únicos; 32,267 xrefs ARM64 a strings (4,116 a nombres) | `uedump` + `tools/verify_dump.py` |
| E-7 | 2,196,944 relocalizaciones `ANDROID_RELA` APS2 decodificadas; `DT_RELACOUNT=2,185,430`; `R_AARCH64_RELATIVE=2,185,462` | `uedump` + verificador Python |
| E-8 | `dump.cs` 94,193 líneas; 94,134 líneas de datos auditadas OK; 4,844 archivos de clase verificados | `dump/verify/independent_report.json` |

### Finding

1. El motor real es **UE 4.26**, por lo que el concepto “`dump.cs` de IL2CPP” debe adaptarse a un **dump estático de nombres/VA/xrefs UE4**; no existe `global-metadata.dat`.
2. `libUE4.so` está stripped: los nombres de clases/funciones/delegados/propiedades se recuperan de `.rodata`; las xrefs de código se localizan decodificando `ADRP+ADD` y `ADR` ARM64.
3. El binario contiene evidencia de lógica de negocio del juego (armas, inventario, IA, UI, vehículos, eventos, Lua/UnLua) en nombres de reflexión, suficiente para un dump estático indexado y auditable.
4. Los `.pak` del OBB están cifrados/empaquetados; no se extrajeron assets en esta fase.

### Path

- Reutilizar `uedump` para cualquier `libUE4.so` ELF64 AArch64: `uedump <elf> <outdir>`.
- Para un SDK UE4 runtime completo: volcar `GObjects`/`GNames` en el proceso del juego y mapear `UClass::Children`, `UFunction::FunctionFlags`, `FProperty::Offset`; usar `dump.cs` actual como índice de nombres y xrefs.
- Para assets: localizar la clave AES/cripto de los `.pak` en `libUE4.so` y desempaquetar `pakchunk*.pak`.

## 4. Diagrama del flujo

```mermaid
flowchart TD
  A["APK objetivo 1.88 GB"] --> B["Triage: aapt + zipfile"]
  B --> C["libUE4.so 288 MB (ELF64 AArch64)"]
  B --> D["main.obb.png (ZIP con 4 .pak)"]
  C --> E["uedump: parser ELF + strings + xrefs ARM64"]
  E --> F["dump.cs + dump/ (4,872 archivos)"]
  F --> G["tools/verify_dump.py (auditoría independiente)"]
  G --> H{"0 mismatches?"}
  H -- "sí" --> I["GitHub Actions: build-and-host-verify"]
  H -- "no" --> J["Corregir dumper y regenerar"]
  J --> E
  I --> K["Emulador x86_64 + KVM (-accel on)"]
  I --> L["Emulador arm64-v8a (ELF ARM64 real)"]
  K --> M["adb push + ejecución + tar + pull"]
  L --> M
  M --> N["verify_dump.py + diff/cmp vs baseline host"]
  N --> O["Artefactos: logs, tar, reportes"]
```

Fuente editable: `docs/workflow.mmd`.

## 5. Verificación de offsets y líneas

`tools/verify_dump.py` re-parsea `libUE4.so` con `struct` (sin usar las estructuras del dumper) y comprueba:

| Comprobación | Resultado local |
|---|---:|
| Secciones (`sections.csv` + `dump.cs`) | 23 / 23 |
| Símbolos `.dynsym` | 1,319 / 1,319 |
| Strings `.rodata` | 134,738 / 134,738 |
| Nombres únicos | 92,793 / 92,793 |
| Agregación de xrefs por nombre | 92,793 / 92,793 |
| Xrefs de nombres (instrucción + target string) | 4,116 / 4,116 |
| Líneas de datos de `dump.cs` | 94,134 / 94,134 |
| Archivos `dump/ue4/classes/*.cs` | 4,844 / 4,844 |
| `offset_audit.csv` filas OK | 94,134 / 94,134 |
| Relocalizaciones APS2 verificadas | 2,196,944 |

Salida: `dump/verify/independent_report.json` con `"ok": true`, `"errors": []`.

## 6. Pruebas en GitHub Actions + emulador Android

Workflow: `.github/workflows/android-emulator.yml`.

- Job `build-and-host-verify`: NDK `r27c`, `make host android`, inspección `file`/`readelf`, descarga de `libUE4.so` desde release, dump host, `verify_dump.py`, publicación de binarios y baseline.
- Job `emulator-x86_64-kvm`: KVM (`/dev/kvm`), emulador API 30 `x86_64` con `-accel on`, ejecución de `uedump-x86_64`, `tar` + `adb pull`, `verify_dump.py`, `diff -r` y `cmp` contra baseline host.
- Job `emulator-arm64`: emulador API 30 `x86_64` con KVM + `qemu-aarch64-static` user-mode dentro del guest Android; ejecución de `uedump-arm64-v8a` (ELF64 AArch64 estático), mismas validaciones y comparación byte a byte. Se usa `qemu-aarch64-static` porque el emulador QEMU2 en host x86_64 rechaza imágenes de sistema `arm64-v8a`; el binario ARM64 se compila con `-fno-emulated-tls` para forzar `PT_TLS` con alineación 64.

Resultado final CI: run `49679093855` (<https://github.com/anhot11/uagame-elf-dumper/actions/runs/49679093855>), **3/3 jobs success** (`build-and-host-verify`, `emulator-x86_64-kvm`, `emulator-arm64`). Evidencia y logs: `docs/CI_EVIDENCE.md`.

## 7. Limitaciones

- `Type`/`Function`/`Property` son inferencias por convención de nombres; no son layouts de `UClass`/`UFunction`/`FProperty`.
- `dump.cs` es estático (nombres, VA, offsets de archivo, xrefs), no un SDK runtime con herencia y offsets de miembros.
- `DT_RELACOUNT` (2,185,430) difiere en 32 de `R_AARCH64_RELATIVE` decodificadas (2,185,462); se reporta la diferencia sin ocultarla.
- El job ARM64 ejecuta el ELF AArch64 con `qemu-aarch64-static` dentro del emulador Android x86_64 acelerado por KVM; no es una imagen de sistema ARM64 nativa porque QEMU2 en host x86_64 no la soporta.
- Los `.pak` no se desempaquetaron.

## 8. Reproducción

```bash
git clone https://github.com/anhot11/uagame-elf-dumper.git
cd uagame-elf-dumper
gh release download target-libue4-8159e281 --pattern libUE4.so --dir target
make host android NDK="$ANDROID_NDK_HOME"
./build/uedump target/libUE4.so out
python3 tools/verify_dump.py target/libUE4.so out
```
