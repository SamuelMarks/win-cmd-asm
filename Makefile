# Reproducible Multi-ISA, Multi-Assembler Build & Verification Orchestrator
# Supports GNU Make 3.81+ (macOS / Linux / MSYS2)
# Usage: make [all|lint|lower|build|verify|package|test|fuzz|coverage|bento-dos|bento-win|bento-test|ci-list|ci-local|ci-docker|ci-dos-qemu|hooks|clean] [TOOLCHAIN=all|nasm|fasm|jwasm|fasmarm|llvm] [TARGET=all|dos16|win16|x86_32|x86_64|arm32|arm64]

TOOLCHAIN ?= all
TARGET ?= all
BUILD_DIR ?= build
DIST_DIR ?= dist/src
BENTO_DIR ?= ../bento
DOS_OS ?= msdos
DOS_TOOLCHAINS ?= all

.PHONY: all lint lower build verify package test fuzz coverage bento-dos bento-win bento-test ci-list ci-local ci-docker ci-dos-qemu hooks clean

all:
	@TOOLCHAIN="$(TOOLCHAIN)" TARGET="$(TARGET)" BUILD_DIR="$(BUILD_DIR)" DIST_DIR="$(DIST_DIR)" bash ./scripts/build-all.sh all

lint:
	@TOOLCHAIN="$(TOOLCHAIN)" bash ./scripts/build-all.sh lint

lower:
	@TOOLCHAIN="$(TOOLCHAIN)" DIST_DIR="$(DIST_DIR)" bash ./scripts/build-all.sh lower

build: lower
	@TOOLCHAIN="$(TOOLCHAIN)" TARGET="$(TARGET)" BUILD_DIR="$(BUILD_DIR)" DIST_DIR="$(DIST_DIR)" bash ./scripts/build-all.sh build

verify:
	@TOOLCHAIN="$(TOOLCHAIN)" TARGET="$(TARGET)" BUILD_DIR="$(BUILD_DIR)" DIST_DIR="$(DIST_DIR)" bash ./scripts/build-all.sh verify

package:
	@TOOLCHAIN="$(TOOLCHAIN)" TARGET="$(TARGET)" BUILD_DIR="$(BUILD_DIR)" DIST_DIR="$(DIST_DIR)" bash ./scripts/build-all.sh package

test:
	@TOOLCHAIN="$(TOOLCHAIN)" TARGET="$(TARGET)" BUILD_DIR="$(BUILD_DIR)" DIST_DIR="$(DIST_DIR)" bash ./scripts/build-all.sh test

fuzz:
	@TOOLCHAIN="$(TOOLCHAIN)" TARGET="$(TARGET)" BUILD_DIR="$(BUILD_DIR)" DIST_DIR="$(DIST_DIR)" bash ./scripts/build-all.sh fuzz

coverage: all
	@cargo llvm-cov --workspace --summary-only --show-missing-lines --fail-under-lines 100 --fail-under-functions 100 -- --skip wine_or_native --skip self_host --skip live_win

bento-dos:
	@sh ./ci/run_dos_qemu_matrix.sh --os "$(DOS_OS)" --toolchain "$(DOS_TOOLCHAINS)" --bento-dir "$(BENTO_DIR)" --build-dir "$(BUILD_DIR)"

bento-win:
	@sh ./ci/run_win_bento_matrix.sh --bento-dir "$(BENTO_DIR)" --build-dir "$(BUILD_DIR)"

bento-test: bento-dos bento-win

ci-list:
	@bash ./ci/replicate_ci.sh --list

ci-local:
	@bash ./ci/replicate_ci.sh --no-docker

ci-docker:
	@bash ./ci/replicate_ci.sh --only docker-ubuntu
	@bash ./ci/replicate_ci.sh --only docker-alpine

ci-dos-qemu:
	@sh ./ci/run_dos_qemu_matrix.sh --os "$(DOS_OS)" --toolchain nasm --bento-dir "$(BENTO_DIR)" --build-dir "$(BUILD_DIR)"

hooks:
	@chmod +x .githooks/pre-commit
	@git config core.hooksPath .githooks

clean:
	@rm -rf "$(BUILD_DIR)" "$(DIST_DIR)" dist/release lcov.info lcov-rust.info
