# uedump - host + Android NDK build
# Usage:
#   make host
#   make android NDK=/path/to/android-ndk
#   make all NDK=/path/to/android-ndk
#   make clean
#
# Android outputs are standalone static ELF executables (API 23+):
#   build/uedump-arm64-v8a
#   build/uedump-armeabi-v7a
#   build/uedump-x86_64

CXX ?= g++
NDK ?= $(ANDROID_NDK_HOME)
API ?= 23
SRC := src/uedump.cpp
BUILD := build

ifeq ($(OS),Windows_NT)
HOST_TAG ?= windows-x86_64
else
HOST_TAG ?= linux-x86_64
endif

TOOLCHAIN := $(NDK)/toolchains/llvm/prebuilt/$(HOST_TAG)/bin
NDK_CXX := $(TOOLCHAIN)/clang++
# -fno-emulated-tls gives a real PT_TLS with 64-byte alignment on arm64
# (Bionic/qemu-user reject underaligned TLS segments on ARM64).
NDK_FLAGS := -static -O2 -std=c++17 -Wall -Wextra -Wno-unused-function -fno-emulated-tls

.PHONY: all host android clean

all: host android

host: $(BUILD)/uedump

$(BUILD)/uedump: $(SRC)
	mkdir -p $(BUILD)
	$(CXX) -O2 -std=c++17 -Wall -Wextra -Wno-unused-function -o $@ $<

android: $(BUILD)/uedump-arm64-v8a $(BUILD)/uedump-armeabi-v7a $(BUILD)/uedump-x86_64

$(BUILD)/uedump-arm64-v8a: $(SRC)
	mkdir -p $(BUILD)
	$(NDK_CXX) --target=aarch64-linux-android$(API) $(NDK_FLAGS) -o $@ $<

$(BUILD)/uedump-armeabi-v7a: $(SRC)
	mkdir -p $(BUILD)
	$(NDK_CXX) --target=armv7a-linux-androideabi$(API) $(NDK_FLAGS) -o $@ $<

$(BUILD)/uedump-x86_64: $(SRC)
	mkdir -p $(BUILD)
	$(NDK_CXX) --target=x86_64-linux-android$(API) $(NDK_FLAGS) -o $@ $<

clean:
	rm -rf $(BUILD)
