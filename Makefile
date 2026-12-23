# Vice Mod Menu (PS5 Standalone Payload for GTA VI PPSA38500 01.002.001)
# Builds against ../ps5-payload-sdk into Vice_Mod_Menu.elf

PS5_HOST ?= ps5
PS5_PORT ?= 9021

PS5_PAYLOAD_SDK ?= $(abspath ../ps5-payload-sdk)
SDK_ROOT         := $(PS5_PAYLOAD_SDK)
PYTHON           ?= python3

# Support both an installed ps5-payload-sdk (toolchain/prospero.mk + target/)
# and an in-tree source/build checkout (host/toolchain/prospero.mk).
ifneq ($(wildcard $(SDK_ROOT)/toolchain/prospero.mk),)
    include $(SDK_ROOT)/toolchain/prospero.mk
    SDK_INSTALLED := 1
else ifneq ($(wildcard $(SDK_ROOT)/host/toolchain/prospero.mk),)
    include $(SDK_ROOT)/host/toolchain/prospero.mk
    SDK_INSTALLED := 0
else
    $(error Unable to locate ps5-payload-sdk at $(SDK_ROOT))
endif

TARGET     := Vice_Mod_Menu.elf
GEN_HDR    := include/natives.hpp
GEN_PY     := scripts/generate_natives.py
NATIVES    := natives/natives.json
CAVE_HDR   := build/cave_blob.hpp

ALL_SRCS   := $(sort $(wildcard src/*.cpp))
SRCS       := $(filter-out src/cave_stub.cpp,$(ALL_SRCS))
OBJS       := $(patsubst src/%.cpp,build/%.o,$(SRCS))
DEPS       := $(OBJS:.o=.d)

CXXFLAGS   := -std=c++20 -O2 -Wall -Wextra -Werror -g -Iinclude -Ibuild \
              -fno-exceptions -fno-rtti -fno-stack-protector -fno-plt

ifeq ($(SDK_INSTALLED),1)
    LDFLAGS  :=
    OBJCOPY  ?= $(SDK_ROOT)/bin/prospero-objcopy
    NM       ?= $(SDK_ROOT)/bin/prospero-nm
else
    # Fallback when ../ps5-payload-sdk has been compiled in-place without `make install`.
    LLVM_CONFIG ?= $(shell command -v llvm-config 2>/dev/null)
    LLVM_BINDIR := $(shell $(LLVM_CONFIG) --bindir)
    CC          := $(LLVM_BINDIR)/clang
    CXX         := $(LLVM_BINDIR)/clang++
    LD          := $(LLVM_BINDIR)/ld.lld
    OBJCOPY     := $(LLVM_BINDIR)/llvm-objcopy
    NM          := $(LLVM_BINDIR)/llvm-nm

    CXXFLAGS += -target x86_64-sie-ps5 \
                -fvisibility-nodllstorageclass=default \
                -femulated-tls \
                -nostdlib++ \
                -isystem $(SDK_ROOT)/include \
                -isystem $(SDK_ROOT)/include/freebsd

    LDFLAGS  := -m elf_x86_64 -pie --eh-frame-hdr \
                -z max-page-size=0x4000 -mllvm -emulated-tls \
                -T $(SDK_ROOT)/host/elf_x86_64.x \
                $(SDK_ROOT)/crt/crt1.o \
                -L$(SDK_ROOT)/libc \
                -L$(SDK_ROOT)/sce_stubs \
                -lc -lkernel_web -lSceLibcInternal -lSceNet \
                --hash-style=gnu
endif

CAVE_CXXFLAGS := -std=c++20 -Os -Wall -Wextra -Werror -Iinclude \
                 -target x86_64-sie-ps5 -fPIC -fvisibility=hidden \
                 -ffreestanding -fno-exceptions -fno-rtti -fno-stack-protector \
                 -fno-plt -fno-jump-tables -mno-red-zone -mno-avx -msse2

.PHONY: all natives clean deploy

all: $(GEN_HDR) $(CAVE_HDR) $(TARGET)

natives: $(GEN_HDR)

# Use the committed native header when the source JSON is unavailable.
ifneq ($(wildcard $(NATIVES)),)
$(GEN_HDR): $(NATIVES) $(GEN_PY)
	@mkdir -p $(dir $@)
	$(PYTHON) $(GEN_PY) --input $(NATIVES) --output $@
else
$(GEN_HDR):
	@echo "Error: $(GEN_HDR) and $(NATIVES) are missing."
	@exit 1
endif

build/cave_stub.o: src/cave_stub.cpp include/cave_ipc.hpp include/font8x8.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(CAVE_CXXFLAGS) -c $< -o $@

build/cave_stub.elf: build/cave_stub.o scripts/cave.ld
	$(LD) -m elf_x86_64 -T scripts/cave.ld -e PadReadStateHook --no-undefined $< -o $@

build/cave_stub.bin: build/cave_stub.elf
	$(OBJCOPY) -O binary $< $@

$(CAVE_HDR): build/cave_stub.bin build/cave_stub.elf scripts/bin2header.py
	$(PYTHON) scripts/bin2header.py build/cave_stub.bin build/cave_stub.elf $(NM) $@

build/%.o: src/%.cpp $(GEN_HDR) $(CAVE_HDR)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -MMD -MP -c $< -o $@

$(TARGET): $(OBJS)
ifeq ($(SDK_INSTALLED),1)
	$(CXX) $(CXXFLAGS) $(LDFLAGS) $(OBJS) -o $@
else
	$(LD) $(LDFLAGS) $(OBJS) -o $@
endif

clean:
	rm -rf build $(TARGET)

deploy: $(TARGET)
	$(PS5_DEPLOY) -h $(PS5_HOST) -p $(PS5_PORT) $<

-include $(DEPS)
